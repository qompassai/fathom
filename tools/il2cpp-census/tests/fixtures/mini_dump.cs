// Synthetic Il2CppDumper-format fixture exercising every cured defect
// class of make_types.py. NOT game data: written for this test suite in
// dump.cs surface format (attribute lines carry the usual RVA tail).

// Namespace: 
public class PlainBase // TypeDefIndex: 100
{
	// Fields
	public int baseField; // 0x10
}

// Namespace: 
[Serializable]
public class SerInline // TypeDefIndex: 101
{
	// Fields
	public int x; // 0x10
	public bool flag; // 0x14
}

// Namespace: 
public class NotSerInline // TypeDefIndex: 102
{
	// Fields
	public int y; // 0x10
}

// Namespace: 
public struct NotSerStruct // TypeDefIndex: 103
{
	// Fields
	public int z; // 0x0
}

// Namespace: 
[Serializable]
public struct SerStruct // TypeDefIndex: 104
{
	// Fields
	public float w; // 0x0
}

// Namespace: 
public enum Host.Mode // TypeDefIndex: 105
{
	public const Host.Mode A = 0;
	public const Host.Mode B = 1;
}

// Namespace: 
public enum Small : byte // TypeDefIndex: 106
{
	public const Small A = 0;
}

// Namespace: 
public class Host : PlainBase // TypeDefIndex: 107
{
	// Fields
	[SerializeField] // RVA: 0x1000 Offset: 0xF00 VA: 0x180001000
	[RangeAttribute] // RVA: 0x1000 Offset: 0xF00 VA: 0x180001000
	private float stackedAttr; // 0x14
	public Host.Mode mode; // 0x18
	public Small small; // 0x1C
	public SerInline ser; // 0x20
	public NotSerInline notSer; // 0x28
	public NotSerStruct notSerStruct; // 0x30
	public SerStruct serStruct; // 0x38
	public Color tint; // 0x3C
	public Gradient grad; // 0x4C
	public ParticleSystem.MinMaxCurve curve; // 0x50
	public NotSerInline[] notSerArr; // 0x58
	public readonly float frozen; // 0x60
	[NonSerialized] // RVA: 0x1000 Offset: 0xF00 VA: 0x180001000
	public int skipped; // 0x64
	private int hidden; // 0x68
}

// Namespace: 
public class Empty // TypeDefIndex: 108
{
	// Fields
	private int runtimeOnly; // 0x10

	// Methods
	public void Tick() { }
}
