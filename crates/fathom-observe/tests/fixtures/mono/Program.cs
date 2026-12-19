using System;
using System.Threading;
using Fathom.Fixture;

public static class Program
{
    public static void Main()
    {
        var a = new PlayerEntity(100, 1.5f, "alpha", 111111111111L);
        var b = new PlayerEntity(200, 2.5f, "bravo", 222222222222L);
        var c = new PlayerEntity(300, 3.5f, "charlie", 333333333333L);
        GameRegistry.Register(a);
        GameRegistry.Register(b);
        GameRegistry.Register(c);
        b.Heal(5);
        Console.WriteLine("FATHOM_FIXTURE_READY entities=" + GameRegistry.Count().ToString());
        Console.Out.Flush();
        while (true)
        {
            Thread.Sleep(1000);
        }
    }
}
