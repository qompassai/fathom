// Logging hub — SPEC S7: named ILogSources emit levelled events; listeners
// subscribe and filter by their own configured level sets. Preloader
// events are buffered and replayed into the hub at chainloader init.

using System;
using System.Collections.Generic;
using System.IO;
using UnityEngine;

namespace Estate.Logging
{
    [Flags]
    public enum LogLevel
    {
        None = 0, Fatal = 1, Error = 2, Warning = 4, Message = 8, Info = 16, Debug = 32,
        All = Fatal | Error | Warning | Message | Info | Debug,
    }

    public sealed class LogEventArgs : EventArgs
    {
        public LogLevel Level;
        public object Data;
        public ILogSource Source;
        public string SourceName { get { return Source == null ? "?" : Source.SourceName; } }
        public override string ToString()
        {
            return "[" + Level + ": " + SourceName + "] " + (Data == null ? "" : Data.ToString());
        }
    }

    public interface ILogSource
    {
        string SourceName { get; }
        event EventHandler<LogEventArgs> LogEvent;
    }

    public interface ILogListener : IDisposable
    {
        LogLevel LogLevelFilter { get; }
        void LogEvent(object sender, LogEventArgs eventArgs);
    }

    public sealed class ManualLogSource : ILogSource
    {
        public string SourceName { get; private set; }
        public event EventHandler<LogEventArgs> LogEvent;
        public ManualLogSource(string sourceName) { SourceName = sourceName; }

        private void Raise(LogLevel level, object data)
        {
            var handler = LogEvent;
            var args = new LogEventArgs { Level = level, Data = data, Source = this };
            if (handler != null) handler(this, args);
            Logger.RaiseDirect(args);
        }

        public void LogFatal(object data) { Raise(LogLevel.Fatal, data); }
        public void LogError(object data) { Raise(LogLevel.Error, data); }
        public void LogWarning(object data) { Raise(LogLevel.Warning, data); }
        public void LogMessage(object data) { Raise(LogLevel.Message, data); }
        public void LogInfo(object data) { Raise(LogLevel.Info, data); }
        public void LogDebug(object data) { Raise(LogLevel.Debug, data); }
    }

    public static class Logger
    {
        private static readonly List<ILogSource> Sources = new List<ILogSource>();
        private static readonly List<ILogListener> Listeners = new List<ILogListener>();
        private static readonly List<LogEventArgs> Buffered = new List<LogEventArgs>();
        private static bool _live;

        public static ManualLogSource CreateLogSource(string name)
        {
            var src = new ManualLogSource(name);
            Sources.Add(src);
            return src;
        }

        public static void AddListener(ILogListener listener) { Listeners.Add(listener); }
        public static void RemoveListener(ILogListener listener) { Listeners.Remove(listener); }

        internal static void RaiseDirect(LogEventArgs args)
        {
            if (!_live) { Buffered.Add(args); return; }
            Dispatch(args);
        }

        /// Called by the chainloader once its listeners exist: buffered
        /// preloader events replay into the hub (SPEC S7).
        public static void GoLiveAndReplay()
        {
            _live = true;
            var replay = Buffered.ToArray();
            Buffered.Clear();
            foreach (var e in replay) Dispatch(e);
        }

        private static void Dispatch(LogEventArgs args)
        {
            foreach (var l in Listeners.ToArray())
            {
                if ((l.LogLevelFilter & args.Level) != 0)
                {
                    try { l.LogEvent(null, args); }
                    catch { /* a listener must never break logging */ }
                }
            }
        }

        public static void Log(LogLevel level, string sourceName, object data)
        {
            RaiseDirect(new LogEventArgs
            {
                Level = level,
                Data = data,
                Source = new ManualLogSource(sourceName),
            });
        }
    }

    public sealed class DiskLogListener : ILogListener
    {
        private readonly string _path;
        private readonly StreamWriter _writer;
        public LogLevel LogLevelFilter { get; private set; }

        public DiskLogListener(string path, LogLevel filter, bool append)
        {
            _path = path;
            LogLevelFilter = filter;
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            _writer = new StreamWriter(new FileStream(path, append ? FileMode.Append : FileMode.Create,
                FileAccess.Write, FileShare.Read)) { AutoFlush = true };
        }

        public void LogEvent(object sender, LogEventArgs e)
        {
            try { _writer.WriteLine(e.ToString()); } catch { }
        }

        public void Dispose() { try { _writer.Dispose(); } catch { } }
        public override string ToString() { return "DiskLogListener(" + _path + ")"; }
    }

    public sealed class UnityLogListener : ILogListener
    {
        public LogLevel LogLevelFilter { get; private set; }
        public UnityLogListener(LogLevel filter) { LogLevelFilter = filter; }

        public void LogEvent(object sender, LogEventArgs e)
        {
            string msg = e.ToString();
            if ((e.Level & (LogLevel.Fatal | LogLevel.Error)) != 0) Debug.LogError(msg);
            else if ((e.Level & LogLevel.Warning) != 0) Debug.LogWarning(msg);
            else Debug.Log(msg);
        }

        public void Dispose() { }
    }
}
