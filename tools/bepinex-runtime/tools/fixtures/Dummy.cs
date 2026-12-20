// Patch-execution fixture: a type with a static constructor and a
// branch/switch/EH-heavy method, so the round-trip + injection tests
// exercise the codec's hard paths.
using System;

public class Dummy
{
    static Dummy()
    {
        Console.WriteLine("DUMMY_CCTOR");
    }

    public static int Branchy(int x)
    {
        int acc = 0;
        try
        {
            switch (x)
            {
                case 0: acc += 1; break;
                case 1: acc += 10; break;
                case 2: acc += 100; break;
                default: acc += 1000; break;
            }
            for (int i = 0; i < x; i++) acc += i;
            if (acc > 50 && x % 2 == 0) acc *= 2;
            else if (acc < 0) acc = -acc;
        }
        catch (Exception)
        {
            acc = -1;
        }
        finally
        {
            acc += 7;
        }
        return acc;
    }

    public static void Touch()
    {
        Console.WriteLine("DUMMY_TOUCH " + Branchy(3));
    }
}
