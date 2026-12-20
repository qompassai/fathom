// Configuration engine — SPEC S5 semantics, mirroring the estate's
// chainloader-core planner implementation of the same contract:
//  - Bind(section, key, default, description): the file's value wins if
//    present and convertible, otherwise the default.
//  - Entries never bound are orphaned entries and are written back on
//    save, so unknown settings survive rewrites.
//  - SaveOnConfigSet (default true) rewrites the file when a bound value
//    changes; SettingChanged / ConfigReloaded events fire.
//  - INI dialect: [section], key = value, ## doc comments carrying the
//    '# Setting type:' / '# Default value:' / '# Acceptable values:'
//    metadata lines generated from the binding.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace Estate.Configuration
{
    public sealed class ConfigDefinition : IEquatable<ConfigDefinition>
    {
        public string Section, Key;
        public ConfigDefinition(string section, string key) { Section = section; Key = key; }
        public bool Equals(ConfigDefinition other)
        {
            return other != null && Section == other.Section && Key == other.Key;
        }
        public override bool Equals(object obj) { return Equals(obj as ConfigDefinition); }
        public override int GetHashCode() { return (Section ?? "").GetHashCode() * 31 + (Key ?? "").GetHashCode(); }
        public override string ToString() { return Section + "." + Key; }
    }

    public sealed class ConfigDescription
    {
        public string Description;
        public object[] AcceptableValues;
        public string AcceptableValuesText;
        public ConfigDescription(string description, object[] acceptableValues = null, string acceptableText = null)
        {
            Description = description; AcceptableValues = acceptableValues; AcceptableValuesText = acceptableText;
        }
    }

    public class ConfigEntryBase
    {
        public ConfigDefinition Definition;
        public ConfigDescription Description;
        public string BoxedValue;
        internal ConfigFile File;
        public virtual void WriteEntry(StringBuilder sb) { }
    }

    public sealed class ConfigEntry<T> : ConfigEntryBase
    {
        private T _value;
        public T DefaultValue { get; private set; }

        internal ConfigEntry(ConfigFile file, ConfigDefinition def, T defaultValue, ConfigDescription desc)
        {
            File = file; Definition = def; Description = desc; DefaultValue = defaultValue;
            _value = defaultValue;
            BoxedValue = ConfigFile.Serialize(defaultValue);
        }

        public T Value
        {
            get { return _value; }
            set
            {
                if (Description != null && Description.AcceptableValues != null)
                {
                    bool ok = false;
                    foreach (var av in Description.AcceptableValues)
                        if (Equals(av, value)) { ok = true; break; }
                    if (!ok) throw new ArgumentOutOfRangeException("value",
                        "value is not in the acceptable set for " + Definition);
                }
                var old = _value;
                _value = value;
                BoxedValue = ConfigFile.Serialize(value);
                if (!Equals(old, value)) File.OnSettingChanged(this);
            }
        }

        internal void SetFromFile(T value) { _value = value; BoxedValue = ConfigFile.Serialize(value); }

        public override void WriteEntry(StringBuilder sb)
        {
            if (Description != null && !string.IsNullOrEmpty(Description.Description))
                // NOTE: Split(char, StringSplitOptions) does not exist in
                // the .NET Standard 2.0 profile Unity 2020.3 embeds; the
                // char[] overload is the portable form (in-game lesson
                // 2026-12-20: MissingMethodException in the probe plugin).
                foreach (var line in Description.Description.Split(new char[] { '\n' }, StringSplitOptions.None))
                    // TrimEnd() parameterless is likewise Standard 2.1+;
                    // the explicit whitespace set is the portable form.
                    sb.Append("## ").Append(line.TrimEnd(new char[] { ' ', '\t', '\r', '\n' })).Append('\n');
            sb.Append("# Setting type: ").Append(typeof(T).FullName).Append('\n');
            sb.Append("# Default value: ").Append(ConfigFile.Serialize(DefaultValue)).Append('\n');
            if (Description != null && Description.AcceptableValues != null)
            {
                sb.Append("# Acceptable values: ");
                for (int i = 0; i < Description.AcceptableValues.Length; i++)
                {
                    if (i > 0) sb.Append(", ");
                    sb.Append(ConfigFile.Serialize(Description.AcceptableValues[i]));
                }
                sb.Append('\n');
            }
            else if (Description != null && !string.IsNullOrEmpty(Description.AcceptableValuesText))
                sb.Append("# Acceptable values: ").Append(Description.AcceptableValuesText).Append('\n');
            sb.Append(Definition.Key).Append(" = ").Append(BoxedValue).Append('\n');
        }
    }

    public sealed class SettingChangedEventArgs : EventArgs
    {
        public ConfigEntryBase ChangedSetting;
    }

    public sealed class ConfigFile
    {
        public string ConfigFilePath { get; private set; }
        public bool SaveOnConfigSet { get; set; }
        public event EventHandler<SettingChangedEventArgs> SettingChanged;
        public event EventHandler ConfigReloaded;

        private readonly Dictionary<ConfigDefinition, ConfigEntryBase> _entries =
            new Dictionary<ConfigDefinition, ConfigEntryBase>();
        // section -> ordered list of (key, raw value) as read from the file
        private readonly Dictionary<string, List<KeyValuePair<string, string>>> _orphans =
            new Dictionary<string, List<KeyValuePair<string, string>>>();
        private readonly List<string> _sectionOrder = new List<string>();

        public ConfigFile(string path)
        {
            ConfigFilePath = path;
            SaveOnConfigSet = true;
            Reload();
        }

        public IEnumerable<ConfigEntryBase> Entries { get { return _entries.Values; } }

        public void Reload()
        {
            _orphans.Clear();
            _sectionOrder.Clear();
            if (!File.Exists(ConfigFilePath)) return;
            string section = "";
            foreach (var rawLine in File.ReadAllLines(ConfigFilePath))
            {
                string line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith("#") || line.StartsWith(";")) continue;
                if (line.StartsWith("[") && line.EndsWith("]"))
                {
                    section = line.Substring(1, line.Length - 2).Trim();
                    if (!_orphans.ContainsKey(section))
                    {
                        _orphans[section] = new List<KeyValuePair<string, string>>();
                        _sectionOrder.Add(section);
                    }
                    continue;
                }
                int eq = line.IndexOf('=');
                if (eq < 0) continue;
                string key = line.Substring(0, eq).Trim();
                string value = line.Substring(eq + 1).Trim();
                List<KeyValuePair<string, string>> list;
                if (!_orphans.TryGetValue(section, out list))
                {
                    list = new List<KeyValuePair<string, string>>();
                    _orphans[section] = list;
                    _sectionOrder.Add(section);
                }
                list.Add(new KeyValuePair<string, string>(key, value));
            }
            // re-apply file values to already-bound entries
            foreach (var e in _entries.Values) TryApplyFromFile(e);
            var handler = ConfigReloaded;
            if (handler != null) handler(this, EventArgs.Empty);
        }

        private string FindRaw(ConfigDefinition def)
        {
            List<KeyValuePair<string, string>> list;
            if (!_orphans.TryGetValue(def.Section, out list)) return null;
            foreach (var kv in list) if (kv.Key == def.Key) return kv.Value;
            return null;
        }

        private void ClaimRaw(ConfigDefinition def)
        {
            List<KeyValuePair<string, string>> list;
            if (_orphans.TryGetValue(def.Section, out list))
                list.RemoveAll(kv => kv.Key == def.Key);
        }

        private void TryApplyFromFile(ConfigEntryBase entry)
        {
            string raw = FindRaw(entry.Definition);
            if (raw == null) return;
            var generic = entry.GetType();
            var m = typeof(ConfigFile).GetMethod("ApplyTyped", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
            // handled by typed path in Bind; Reload re-application uses the
            // stored converter registered at bind time.
            Action<string> conv;
            if (_converters.TryGetValue(entry.Definition, out conv))
            {
                try { conv(raw); ClaimRaw(entry.Definition); } catch { /* unconvertible: default stands */ }
            }
            _ = generic; _ = m;
        }

        private readonly Dictionary<ConfigDefinition, Action<string>> _converters =
            new Dictionary<ConfigDefinition, Action<string>>();

        public ConfigEntry<T> Bind<T>(string section, string key, T defaultValue, string description = null)
        {
            return Bind(new ConfigDefinition(section, key), defaultValue,
                description == null ? null : new ConfigDescription(description));
        }

        public ConfigEntry<T> Bind<T>(ConfigDefinition def, T defaultValue, ConfigDescription desc)
        {
            ConfigEntryBase existing;
            if (_entries.TryGetValue(def, out existing)) return (ConfigEntry<T>)existing;
            var entry = new ConfigEntry<T>(this, def, defaultValue, desc);
            _entries[def] = entry;
            _converters[def] = raw =>
            {
                T parsed;
                if (TryParse(raw, out parsed)) entry.SetFromFile(parsed);
                else throw new FormatException("unconvertible value for " + def);
            };
            string rawExisting = FindRaw(def);
            if (rawExisting != null)
            {
                try { _converters[def](rawExisting); ClaimRaw(def); }
                catch { /* default stands; entry stays orphaned in the file */ }
            }
            return entry;
        }

        internal void OnSettingChanged(ConfigEntryBase entry)
        {
            var handler = SettingChanged;
            if (handler != null) handler(this, new SettingChangedEventArgs { ChangedSetting = entry });
            if (SaveOnConfigSet) Save();
        }

        public void Save()
        {
            var dir = Path.GetDirectoryName(ConfigFilePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var sb = new StringBuilder();
            var writtenSections = new HashSet<string>();
            // bound entries grouped by section, in bind order
            var bySection = new Dictionary<string, List<ConfigEntryBase>>();
            foreach (var e in _entries.Values)
            {
                List<ConfigEntryBase> l;
                if (!bySection.TryGetValue(e.Definition.Section, out l))
                { l = new List<ConfigEntryBase>(); bySection[e.Definition.Section] = l; }
                l.Add(e);
            }
            foreach (var section in _sectionOrder)
            {
                if (!bySection.ContainsKey(section) && !_orphans.ContainsKey(section)) continue;
                WriteSection(sb, section, bySection, writtenSections);
            }
            foreach (var section in bySection.Keys)
                if (!writtenSections.Contains(section))
                    WriteSection(sb, section, bySection, writtenSections);
            File.WriteAllText(ConfigFilePath, sb.ToString());
        }

        private void WriteSection(StringBuilder sb, string section,
            Dictionary<string, List<ConfigEntryBase>> bySection, HashSet<string> written)
        {
            written.Add(section);
            sb.Append('[').Append(section).Append("]\n\n");
            List<ConfigEntryBase> bound;
            if (bySection.TryGetValue(section, out bound))
                foreach (var e in bound) { e.WriteEntry(sb); sb.Append('\n'); }
            List<KeyValuePair<string, string>> orphans;
            if (_orphans.TryGetValue(section, out orphans))
                foreach (var kv in orphans)
                    sb.Append(kv.Key).Append(" = ").Append(kv.Value).Append('\n');
            sb.Append('\n');
        }

        // ------------------------------------------------------- conversion

        public static string Serialize(object value)
        {
            if (value == null) return "";
            if (value is bool) return (bool)value ? "true" : "false";
            if (value is float) return ((float)value).ToString("R", CultureInfo.InvariantCulture);
            if (value is double) return ((double)value).ToString("R", CultureInfo.InvariantCulture);
            if (value.GetType().IsEnum) return value.ToString();
            var s = value as string;
            if (s != null) return s;
            var conv = value as IConvertible;
            if (conv != null) return conv.ToString(CultureInfo.InvariantCulture);
            return value.ToString();
        }

        public static bool TryParse<T>(string raw, out T value)
        {
            value = default(T);
            Type t = typeof(T);
            try
            {
                if (t == typeof(string)) { value = (T)(object)raw; return true; }
                if (t == typeof(bool))
                {
                    bool b; if (!bool.TryParse(raw, out b)) return false;
                    value = (T)(object)b; return true;
                }
                if (t == typeof(int))
                {
                    int i; if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out i)) return false;
                    value = (T)(object)i; return true;
                }
                if (t == typeof(float))
                {
                    float f; if (!float.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out f)) return false;
                    value = (T)(object)f; return true;
                }
                if (t == typeof(double))
                {
                    double dd; if (!double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out dd)) return false;
                    value = (T)(object)dd; return true;
                }
                if (t.IsEnum)
                {
                    // flags enums: comma-separated names; plain enums: one name or number
                    object acc = Enum.ToObject(t, 0);
                    foreach (var part in raw.Split(new char[] { ',' }, StringSplitOptions.None))
                    {
                        var name = part.Trim();
                        if (name.Length == 0) continue;
                        object one = Enum.Parse(t, name, true);
                        acc = Enum.ToObject(t, Convert.ToInt32(acc, CultureInfo.InvariantCulture) |
                            Convert.ToInt32(one, CultureInfo.InvariantCulture));
                    }
                    value = (T)acc; return true;
                }
                return false;
            }
            catch { return false; }
        }
    }
}
