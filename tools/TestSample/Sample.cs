using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;

namespace UnityEngine
{
    public class MonoBehaviour { }
    public class SerializeFieldAttribute : Attribute { }
}

// Minimal HarmonyLib-shaped stub so the test models a real Harmony patch
// target without an external dependency: [HarmonyPatch(type, "Search")],
// Prefix/Postfix conventions and reflection-by-string lookups.
namespace HarmonyLib
{
    [AttributeUsage(AttributeTargets.All, AllowMultiple = true)]
    public sealed class HarmonyPatchAttribute : Attribute
    {
        public HarmonyPatchAttribute() { }
        public HarmonyPatchAttribute(Type targetType, string methodName) { }
        public HarmonyPatchAttribute(string targetType, string methodName) { }
        public HarmonyPatchAttribute(Type targetType) { }
    }

    public static class AccessTools
    {
        // Marker for "this method resolves members of the typeof argument by name".
        public static void Touch(Type t) { }
    }
}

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

        public static int Mod(int a, int b) { return a % b; }

        public static float FloatCalc(float a, float b) { return (a * 2f + b) / 3f % 2f; }
        public static double DoubleCalc(double a, double b) { return (a * 3.0 - b) / 4.0 % 2.5; }
        public static int DivMin(int a)
        {
            try { return a / 1; }
            catch (OverflowException) { return 777; }
        }

        // CursorPolygonDistance pattern from the real mod:
        // polygon[(i + 1) % polygon.Length]
        public static int NextSum(int[] p)
        {
            int s = 0;
            for (int i = 0; i < p.Length; i++) s += p[(i + 1) % p.Length];
            return s;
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

        public static Vec VecIdentity(Vec v) { return v; }
        public static Vec VecSwap(Vec v) { Vec r = v; r.X = v.Y; r.Y = v.X; return r; }
        public static Box<int> BoxIdentity(Box<int> b) { return b; }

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

    public struct Vec
    {
        public float X;
        public float Y;
        public Vec(float x, float y) { X = x; Y = y; }
    }

    public struct Box<T>
    {
        public T Value;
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

    public class FakePlugin : UnityEngine.MonoBehaviour
    {
        [UnityEngine.SerializeField] private int _counter = 5;
        private string _secret = "x";
        public int CounterValue { get { return _counter; } }
        private void Awake() { _counter++; Helper(); }
        private void OnGUI() { }
        private void Helper() { _secret = "y"; }
        public void CallAwake() { Awake(); }
    }

    // Generic declaring type whose private method is a Harmony patch target
    // (mirrors the reported MissingMethodException for SceneSet`1.Search).
    public sealed class SceneSet<T>
    {
        private int _searchCount;
        private int _hiddenHits;
        private string Search(string query) { _searchCount++; _hiddenHits++; return "found:" + query + ":" + _searchCount; }
        public string CallSearch(string query) { return Search(query); }
    }

    // Stand-in for a game type patched via the empty-[HarmonyPatch] +
    // TargetMethod() convention used throughout the real mod.
    public sealed class GameLike
    {
        private string Hurt(string name) { return "hurt:" + name; }
        public string CallHurt(string name) { return Hurt(name); }
    }

    [HarmonyLib.HarmonyPatch]
    public static class GameLikeHurtPatch
    {
        static bool Prepare() { return TargetMethod() != null; }
        static MethodBase TargetMethod()
        {
            return typeof(GameLike).GetMethod("Hurt", BindingFlags.NonPublic | BindingFlags.Instance);
        }
        static IEnumerable<MethodBase> TargetMethods()
        {
            var m = TargetMethod();
            if (m != null) yield return m;
        }
        static bool Prefix(GameLike __instance, ref string _name) { return true; }
    }

    // Manual patch hooks (NameSpoofRuntimeHooks style): installed by
    // GetMethod("RpcPrefix") and called by Harmony with arguments matched
    // BY PARAMETER NAME (_playerName, stream are original-argument names).
    public static class ManualHooks
    {
        public static bool RpcPrefix(string __instanceName, ref string _playerName, string stream, int __3) { return true; }
        public static void Install()
        {
            var m = typeof(ManualHooks).GetMethod("RpcPrefix", BindingFlags.Public | BindingFlags.Static);
            if (m == null) throw new MissingMethodException("RpcPrefix");
        }
    }

    [HarmonyLib.HarmonyPatch(typeof(SceneSet<>), "Search")]
    public static class SceneSetSearchPatch
    {
        // Harmony discovers this method BY THE NAME "Prefix" and injects
        // arguments BY PARAMETER NAME (__instance, the original argument
        // "query", and the private field via "____searchCount").
        public static bool Prefix(SceneSet<string> __instance, string query, int ____searchCount)
        {
            return query != null;
        }
        // ____hiddenHits: Harmony injects the private _hiddenHits field of the
        // target instance; the field name appears in NO string literal.
        public static void Postfix(int ____hiddenHits) { }
    }

    public static class HarmonySim
    {
        // AccessTools.Method(typeof(SceneSet<>), "Search")-style lookup.
        public static string FindAndCallSearch()
        {
            Type t = typeof(SceneSet<string>);
            MethodInfo m = t.GetMethod("Search", BindingFlags.NonPublic | BindingFlags.Instance);
            if (m == null) throw new MissingMethodException("void .SceneSet`1.Search()");
            object inst = Activator.CreateInstance(t);
            return (string)m.Invoke(inst, new object[] { "abc" });
        }

        // Traverse-style private field lookup by string name.
        public static int ReadSearchCount(object instance)
        {
            FieldInfo f = instance.GetType().GetField("_searchCount", BindingFlags.NonPublic | BindingFlags.Instance);
            if (f == null) throw new MissingMethodException("field _searchCount");
            return (int)f.GetValue(instance);
        }
    }

    public class NativeCalls
    {
        [DllImport("libc", EntryPoint = "getpid", CallingConvention = CallingConvention.Cdecl)]
        public static extern int GetPid();
    }
}
