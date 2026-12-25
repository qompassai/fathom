// Synthetic Il2CppDumper-format fixture for the 2026-12-24 residual
// cures (defect classes G and H in make_types.py): generic type
// resolution and enum underlying types derived from value__.
// NOT game data: written for this test suite in dump.cs surface
// format (attribute lines carry the usual RVA tail).

// Namespace: 
public interface IObserver<T> // TypeDefIndex: 200
{
}

// Namespace: 
[Serializable]
public struct RefBox<T> // TypeDefIndex: 201
{
	// Fields
	public int id; // 0x0
	public T value; // 0x4
}

// Namespace: 
public struct NativeBag<T> // TypeDefIndex: 202
{
	// Fields
	public int n; // 0x0
}

// Namespace: 
public enum ByteByValue // TypeDefIndex: 203
{
	public byte value__; // 0x0
	public const ByteByValue A = 0;
	public const ByteByValue B = 1;
}

// Namespace: 
public enum LongByValue // TypeDefIndex: 204
{
	public long value__; // 0x0
	public const LongByValue A = 0;
}

// Namespace: 
[Serializable]
public struct EnumPair // TypeDefIndex: 205
{
	// Fields
	public ByteByValue kind; // 0x0
	public int after; // 0x4
}

// Namespace: 
public class ResidualHost // TypeDefIndex: 206
{
	// Fields
	public ByteByValue kind; // 0x10
	public LongByValue big; // 0x18
	public EnumPair pair; // 0x20
	public RefBox<float> boxed; // 0x28
	public IObserver<int> watcher; // 0x30
	public NativeBag<int> bag; // 0x38
	public byte* raw; // 0x40
	public Func<float> getter; // 0x48
	public Action<int> setter; // 0x50
	public Nullable<int> maybe; // 0x58
	public HashSet<int> seen; // 0x60
	public LinkedList<int> linked; // 0x68
	public Buf.<data>e__FixedBuffer data; // 0x70
	[SerializeField] // RVA: 0x1000 Offset: 0xF00 VA: 0x180001000
	protected internal List<int> numbers; // 0x78
}
