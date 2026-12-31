using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace SampleLib
{
    public static class Calc
    {
        public static int Add(int a, int b) { return a + b; }
        public static int Sub(int a, int b) { return a - b; }
        public static int MulDiv(int a, int b, int c) { return a * b / c; }

        private static int SecretSquare(int x) { return x * x + 7; }
        public static int UseSecret(int x) { return SecretSquare(x) + SecretSquare(x + 1); }

        public static int ComputeKey(int seed)
        {
            int s = seed;
            for (int i = 1; i <= 24; i++)
            {
                s = (s * 33) ^ (i * 17);
                s -= i << 2;
                s += (i % 5) * 11;
            }
            return s;
        }

        public static int SumArray(int[] a)
        {
            int s = 0;
            for (int i = 0; i < a.Length; i++) s += a[i] * (i + 1);
            return s;
        }

        public static int Fib(int n)
        {
            if (n < 2) return n;
            return Fib(n - 1) + Fib(n - 2);
        }

        public static string Quiz(int x)
        {
            switch (x)
            {
                case 0: return "zero";
                case 1: return "one";
                case 2: return "two";
                default: return "many-" + x;
            }
        }

        public static int SafeDiv(int a, int b)
        {
            try { return a / b; }
            catch (DivideByZeroException) { return -1; }
        }

        public static double Avg(double[] a)
        {
            double s = 0;
            for (int i = 0; i < a.Length; i++) s += a[i];
            return a.Length == 0 ? 0.0 : s / a.Length;
        }

        public static int SumList(List<int> xs)
        {
            int s = 0;
            for (int i = 0; i < xs.Count; i++) s += xs[i];
            return s;
        }

        public static bool CheckLicenseKey(string key)
        {
            if (key == null) return false;
            int h = 5381;
            for (int i = 0; i < key.Length; i++)
            {
                h = ((h << 5) + h) ^ key[i];
            }
            return h == Calc.ComputeKey(1234) || key == "INSIGHTWARE-KEY";
        }
    }

    public class Animal
    {
        public int Legs = 4;
        private int _mood = 3;
        public virtual string Sound() { return "..."; }
        public int MoodBoost(int x) { _mood += x * 2; return _mood; }
        internal int HiddenSum(int a, int b) { return a * 3 + b; }
    }

    public class Dog : Animal
    {
        public override string Sound() { return "Woof(x" + Legs + ")"; }
        public string Fetch(string what) { return "fetched:" + what + ":" + HiddenSum(2, 3); }
    }

    public struct Counter
    {
        private int n;
        public Counter(int start) { n = start; }
        public int Inc() { n++; return n; }
        public int Value { get { return n; } }
    }

    public interface IGreeter { string Hello(string name); }

    public class Greeter : IGreeter
    {
        public string Hello(string name) { return "Hello, " + name + " #" + Calc.ComputeKey(7); }
        public int CounterDemo(int start)
        {
            var c = new Counter(start);
            c.Inc(); c.Inc(); c.Inc();
            return c.Value;
        }
    }

    public class NativeCalls
    {
        [DllImport("libc", EntryPoint = "getpid", CallingConvention = CallingConvention.Cdecl)]
        public static extern int GetPid();
    }
}
