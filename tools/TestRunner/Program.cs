using System;
using System.IO;
using System.Linq;
using System.Reflection;
using ObfEngine;

class Program
{
    static int failures = 0;
    static void Check(string name, object actual, object expected)
    {
        bool ok = object.Equals(actual, expected);
        Console.WriteLine((ok ? "PASS " : "FAIL ") + name + ": actual=" + actual + " expected=" + expected);
        if (!ok) failures++;
    }

    static object CallStatic(Type t, string method, params object[] args)
    {
        var m = t.GetMethod(method, BindingFlags.Public | BindingFlags.Static);
        if (m == null) { Console.WriteLine("FAIL missing method " + t.FullName + "." + method); failures++; return null; }
        return m.Invoke(null, args);
    }

    static int Main(string[] args)
    {
        if (args.Length < 3)
        {
            Console.WriteLine("usage: TestRunner <sampleDll> <outDll> <balanced|max|rename-only>");
            return 2;
        }
        string sample = Path.GetFullPath(args[0]);
        string outDll = Path.GetFullPath(args[1]);
        string mode = args[2];

        var analysis = AssemblyInspector.AnalyzeFile(sample);
        Console.WriteLine("ANALYSIS framework=" + analysis.DetectedFramework + " types=" + analysis.TypeCount + " methods=" + analysis.MethodCount + " pinvoke=" + analysis.UsesPInvoke);

        var o = new ObfuscationOptions();
        o.InputPath = sample;
        o.OutputDirectory = Path.GetDirectoryName(outDll);
        o.OverwriteInput = false;
        o.OutputDirectory = Path.GetDirectoryName(outDll);
        // overwrite trick: set output file via directory + rename after; simpler: use OutputDirectory=file path handling
        o.OutputDirectory = outDll;
        o.EmbedRuntime = true;
        o.AntiDebug = true;
        o.AntiVm = false;
        o.AntiPatch = mode != "rename-only";
        o.Reaction = ReactionMode.FailFast;
        o.ProtectImports = mode != "rename-only";
        o.IndirectCalls = mode != "rename-only";
        o.MutateMath = mode != "rename-only";
        o.XorIndices = mode != "rename-only";
        o.Rename = true;
        o.RenameOptions.RenamePublicMembers = false;
        o.Safety.KeepPublicApi = true;
        o.Virtualize = mode != "rename-only";
        if (mode == "max")
        {
            o.VirtualizeOptions.Mode = VirtualizeMode.AllSupported;
            o.VirtualizeOptions.MinIlSize = 1;
            o.VirtualizeOptions.MaxMethods = 0;
        }
        else
        {
            o.VirtualizeOptions.Mode = VirtualizeMode.KeyMethods;
        }
        if (mode.StartsWith("math") && mode.Length == 5 && char.IsDigit(mode[4]))
        {
            int lvl = mode[4] - '0';
            if (lvl >= 2 && lvl <= 5)
            {
                o.Virtualize = false;
                o.ProtectImports = false;
                o.IndirectCalls = false;
                o.XorIndices = false;
                o.AntiPatch = false;
                o.MutateMath = true;
                o.MathMutationLevel = lvl;
            }
        }
        if (mode == "force")
        {
            o.Virtualize = false;
            o.ProtectImports = false;
            o.IndirectCalls = false;
            o.MutateMath = false;
            o.XorIndices = false;
            o.AntiPatch = false;
            o.RenameOptions.Force = true;
            o.RenameOptions.RenamePublicMembers = true;
            o.RenameOptions.RenameNamespaces = true;
            o.RenameOptions.RenameLocals = true;
            o.RenameOptions.RenameEvents = true;
            o.RenameOptions.Alphabet = "абвгдеёжзийклмнопрстуфхцчшщэюяАБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЭЮЯ0123456789";
            o.Safety.KeepPublicApi = false;
        }
        o.LogCallback = m => Console.WriteLine("LOG " + m);

        var report = Obfuscator.Obfuscate(o);
        Console.WriteLine("REPORT success=" + report.Success + " virt=" + report.VirtualizedMethods + " indirect=" + report.IndirectCallSites + " mutated=" + report.MutatedOperations + " xor=" + report.XoredIndices + " imports=" + report.ProtectedImports + " renamedT=" + report.RenamedTypes + " renamedM=" + report.RenamedMethods);
        if (!report.Success) { Console.WriteLine(report.Error); return 1; }
        if (!string.Equals(report.OutputPath, outDll, StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("NOTE output path=" + report.OutputPath);
            outDll = report.OutputPath;
        }

        var asm = Assembly.LoadFrom(outDll);

        if (mode != "force")
        {
            // Unity magic methods / serialized fields must survive renaming
            var fakeType = asm.GetType("SampleLib.FakePlugin");
            Check("UnityAwakePreserved", fakeType.GetMethod("Awake", BindingFlags.NonPublic | BindingFlags.Instance) != null, true);
            Check("UnityOnGuiPreserved", fakeType.GetMethod("OnGUI", BindingFlags.NonPublic | BindingFlags.Instance) != null, true);
            Check("UnitySerializedFieldPreserved", fakeType.GetField("_counter", BindingFlags.NonPublic | BindingFlags.Instance) != null, true);
            Check("UnityHelperRenamed", fakeType.GetMethod("Helper", BindingFlags.NonPublic | BindingFlags.Instance) == null, true);
            var fakeInst = Activator.CreateInstance(fakeType);
            fakeType.GetMethod("CallAwake").Invoke(fakeInst, null);
            Check("UnityAwakeRuns", fakeType.GetProperty("CounterValue").GetValue(fakeInst), 6);
        }

        if (mode == "force")
        {
            var allTypes = asm.GetTypes();
            Func<char, bool> isCyr = c => (c >= 'А' && c <= 'я') || c == 'Ё' || c == 'ё';
            Check("ForceNoSampleLibNamespace", allTypes.All(t => t.Namespace != "SampleLib"), true);
            Check("ForceCyrillicTypeNames", allTypes.Any(t => t.Name.Any(isCyr)), true);
            Check("ForceCyrillicGeneratedNamespace", allTypes.Any(t => !string.IsNullOrEmpty(t.Namespace) && t.Namespace.Any(isCyr)), true);
            // Harmony by-name surface must survive even Force renaming.
            Check("ForceHarmonyTargetSearchPreserved", allTypes.Any(t => t.GetMethods(BindingFlags.NonPublic | BindingFlags.Instance).Any(mm => mm.Name == "Search")), true);
            Check("ForceHarmonyPatchPrefixPreserved", allTypes.Any(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static).Any(mm => mm.Name == "Prefix")), true);
            Check("ForceHarmonyFieldPreserved", allTypes.Any(t => t.GetFields(BindingFlags.NonPublic | BindingFlags.Instance).Any(ff => ff.Name == "_searchCount")), true);
            Check("ForceHarmonyTargetMethodPreserved", allTypes.Any(t => t.GetMethods(BindingFlags.NonPublic | BindingFlags.Static).Any(mm => mm.Name == "TargetMethod")), true);
            Check("ForceHarmonyManualHookPreserved", allTypes.Any(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static).Any(mm => mm.Name == "RpcPrefix" && mm.GetParameters().Any(pp => pp.Name == "_playerName"))), true);
            Console.WriteLine(failures == 0 ? "ALL PASS" : ("FAILURES=" + failures));
            return failures == 0 ? 0 : 1;
        }

        var calc = asm.GetType("SampleLib.Calc");
        if (calc == null) { Console.WriteLine("FAIL SampleLib.Calc not found (public renamed?)"); return 1; }

        // expected ComputeKey computed independently
        int ExpectedComputeKey(int seed)
        {
            int s = seed;
            for (int i = 1; i <= 24; i++) { s = (s * 33) ^ (i * 17); s -= i << 2; s += (i % 5) * 11; }
            return s;
        }

        Check("Add", CallStatic(calc, "Add", 40, 2), 42);
        Check("Sub", CallStatic(calc, "Sub", 10, 25), -15);
        Check("MulDiv", CallStatic(calc, "MulDiv", 6, 7, 3), 14);
        Check("UseSecret", CallStatic(calc, "UseSecret", 5), (25 + 7) + (36 + 7));
        Check("ComputeKey", CallStatic(calc, "ComputeKey", 1234), ExpectedComputeKey(1234));
        Check("SumArray", CallStatic(calc, "SumArray", new object[] { new[] { 1, 2, 3, 4 } }), 1 * 1 + 2 * 2 + 3 * 3 + 4 * 4);
        Check("Fib", CallStatic(calc, "Fib", 10), 55);
        Check("Quiz0", CallStatic(calc, "Quiz", 0), "zero");
        Check("Quiz9", CallStatic(calc, "Quiz", 9), "many-9");
        Check("SafeDiv-ok", CallStatic(calc, "SafeDiv", 100, 7), 14);
        Check("SafeDiv-zero", CallStatic(calc, "SafeDiv", 1, 0), -1);
        Check("ModPos", CallStatic(calc, "Mod", 7, 3), 1);
        Check("ModNegDividend", CallStatic(calc, "Mod", -7, 3), -1);
        Check("ModNegDivisor", CallStatic(calc, "Mod", 7, -3), 1);
        Check("ModNextSum", CallStatic(calc, "NextSum", new object[] { new[] { 10, 20, 30 } }), 60);
        Check("FloatCalcMath", CallStatic(calc, "FloatCalc", 1.5f, 2.5f), (1.5f * 2f + 2.5f) / 3f % 2f);
        Check("DoubleCalcMath", CallStatic(calc, "DoubleCalc", 2.5, 1.25), (2.5 * 3.0 - 1.25) / 4.0 % 2.5);
        Check("DivMinByOne", CallStatic(calc, "DivMin", int.MinValue), int.MinValue);
        Check("Avg", CallStatic(calc, "Avg", new object[] { new[] { 1.0, 2.0, 6.0 } }), 3.0);
        var listType = typeof(System.Collections.Generic.List<int>);
        var list = Activator.CreateInstance(listType);
        listType.GetMethod("Add").Invoke(list, new object[] { 5 });
        listType.GetMethod("Add").Invoke(list, new object[] { -2 });
        listType.GetMethod("Add").Invoke(list, new object[] { 10 });
        Check("SumList", CallStatic(calc, "SumList", list), 13);
        Check("CheckLicenseKey-good", CallStatic(calc, "CheckLicenseKey", "INSIGHTWARE-KEY"), true);
        Check("CheckLicenseKey-bad", CallStatic(calc, "CheckLicenseKey", "nope"), false);

        var dogType = asm.GetType("SampleLib.Dog");
        var dog = Activator.CreateInstance(dogType);
        var sound = dogType.GetMethod("Sound");
        Check("Dog.Sound", sound.Invoke(dog, null), "Woof(x4)");
        var fetch = dogType.GetMethod("Fetch");
        Check("Dog.Fetch", fetch.Invoke(dog, new object[] { "ball" }), "fetched:ball:9");
        var boost = typeof(object).Assembly; // noop
        var animalType = asm.GetType("SampleLib.Animal");
        var mood = animalType.GetMethod("MoodBoost");
        Check("MoodBoost", mood.Invoke(dog, new object[] { 5 }), 13);

        var greeterType = asm.GetType("SampleLib.Greeter");
        var greeter = Activator.CreateInstance(greeterType);
        var hello = greeterType.GetMethod("Hello");
        Check("Greeter.Hello", hello.Invoke(greeter, new object[] { "Ada" }), "Hello, Ada #" + ExpectedComputeKey(7));
        var counterDemo = greeterType.GetMethod("CounterDemo");
        Check("CounterDemo", counterDemo.Invoke(greeter, new object[] { 10 }), 13);

        var vecType = asm.GetType("SampleLib.Vec");
        var vec = Activator.CreateInstance(vecType, 2.5f, -1.5f);
        object vecRes = CallStatic(calc, "VecIdentity", vec);
        Check("VecIdentity.X", vecType.GetField("X").GetValue(vecRes), 2.5f);
        Check("VecIdentity.Y", vecType.GetField("Y").GetValue(vecRes), -1.5f);
        object vecSwapRes = CallStatic(calc, "VecSwap", vec);
        Check("VecSwap.X", vecType.GetField("X").GetValue(vecSwapRes), -1.5f);
        Check("VecSwap.Y", vecType.GetField("Y").GetValue(vecSwapRes), 2.5f);

        var boxType = asm.GetType("SampleLib.Box`1").MakeGenericType(typeof(int));
        var box = Activator.CreateInstance(boxType);
        boxType.GetField("Value").SetValue(box, 42);
        object boxRes = CallStatic(calc, "BoxIdentity", box);
        Check("BoxIdentity", boxType.GetField("Value").GetValue(boxRes), 42);

        // ---- Harmony: patch targets / patch methods resolved BY NAME ----
        var sceneSetOpen = asm.GetType("SampleLib.SceneSet`1");
        Check("HarmonyGenericTypeFound", sceneSetOpen != null, true);
        if (sceneSetOpen != null)
        {
            var concrete = sceneSetOpen.MakeGenericType(typeof(string));
            var searchMethod = concrete.GetMethod("Search", BindingFlags.NonPublic | BindingFlags.Instance);
            Check("HarmonyTargetSearchPreserved", searchMethod != null, true);
            if (searchMethod != null)
                Check("HarmonyTargetParamPreserved", searchMethod.GetParameters()[0].Name, "query");

            var field = concrete.GetField("_searchCount", BindingFlags.NonPublic | BindingFlags.Instance);
            Check("HarmonyTraverseFieldPreserved", field != null, true);
            // Referenced ONLY via a ___-prefixed patch parameter on the target type.
            Check("HarmonyUnderscoreFieldPreserved", concrete.GetField("_hiddenHits", BindingFlags.NonPublic | BindingFlags.Instance) != null, true);

            var simType = asm.GetType("SampleLib.HarmonySim");
            Check("HarmonyFindAndCallSearch", CallStatic(simType, "FindAndCallSearch"), "found:abc:1");
            if (field != null)
            {
                object inst2 = Activator.CreateInstance(concrete);
                concrete.GetMethod("CallSearch").Invoke(inst2, new object[] { "q" });
                object cnt = simType.GetMethod("ReadSearchCount").Invoke(null, new object[] { inst2 });
                Check("HarmonyReadSearchCount", cnt, 1);
            }

            var patchType = asm.GetType("SampleLib.SceneSetSearchPatch");
            var prefix = patchType.GetMethod("Prefix", BindingFlags.Public | BindingFlags.Static);
            Check("HarmonyPatchPrefixPreserved", prefix != null, true);
            if (prefix != null)
            {
                string pnames = string.Join(",", prefix.GetParameters().Select(p => p.Name));
                Check("HarmonyPatchPrefixParamsPreserved", pnames, "__instance,query,____searchCount");
            }
            Check("HarmonyPatchPostfixPreserved", patchType.GetMethod("Postfix", BindingFlags.Public | BindingFlags.Static) != null, true);

            // Empty [HarmonyPatch] + TargetMethod()/TargetMethods()/Prepare()
            // convention (the real mod's main patch shape).
            var hurtPatch = asm.GetType("SampleLib.GameLikeHurtPatch");
            Check("HarmonyTargetMethodTypeFound", hurtPatch != null, true);
            if (hurtPatch != null)
            {
                var tm = hurtPatch.GetMethod("TargetMethod", BindingFlags.NonPublic | BindingFlags.Static);
                Check("HarmonyTargetMethodPreserved", tm != null, true);
                Check("HarmonyTargetMethodsPreserved", hurtPatch.GetMethod("TargetMethods", BindingFlags.NonPublic | BindingFlags.Static) != null, true);
                Check("HarmonyPreparePreserved", hurtPatch.GetMethod("Prepare", BindingFlags.NonPublic | BindingFlags.Static) != null, true);
                if (tm != null)
                {
                    var target = tm.Invoke(null, null) as MethodBase;
                    Check("HarmonyTargetMethodResolves", target != null ? target.Name : null, "Hurt");
                }
                var hp = hurtPatch.GetMethod("Prefix", BindingFlags.NonPublic | BindingFlags.Static);
                if (hp != null)
                    Check("HarmonyEmptyAttrPrefixParams", string.Join(",", hp.GetParameters().Select(p => p.Name)), "__instance,_name");
            }

            // Manual hooks: params matched by Harmony to original arguments.
            var hooksType = asm.GetType("SampleLib.ManualHooks");
            var rpc = hooksType == null ? null : hooksType.GetMethod("RpcPrefix", BindingFlags.Public | BindingFlags.Static);
            Check("HarmonyManualHookPreserved", rpc != null, true);
            if (rpc != null)
                Check("HarmonyManualHookParamsPreserved", string.Join(",", rpc.GetParameters().Select(p => p.Name)), "__instanceName,_playerName,stream,__3");
        }

        Console.WriteLine(failures == 0 ? "ALL PASS" : ("FAILURES=" + failures));
        return failures == 0 ? 0 : 1;
    }
}
