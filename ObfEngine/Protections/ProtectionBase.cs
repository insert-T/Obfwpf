using dnlib.DotNet;
using System;
using System.Collections.Generic;

namespace ObfEngine.Protections
{
    public abstract class ProtectionBase
    {
        protected readonly Ctx ctx;
        protected readonly ObfuscationReport report;

        protected ProtectionBase(Ctx ctx, ObfuscationReport report)
        {
            this.ctx = ctx;
            this.report = report;
        }

        public abstract void Run();

        // Harmony discovers patch methods BY NAME (PatchAll/PatchClassProcessor):
        // Prefix/Postfix/Transpiler/Finalizer/ReversePatch/Prepare/Cleanup and
        // the target-discovery methods TargetMethod/TargetMethods. Other
        // protections must not rewrite their bodies (virtualization would
        // replace a transpiler's IL-emitting code with a VM stub, indirect
        // calls/tick insertion can disturb signature-based injection).
        protected static readonly HashSet<string> HarmonyPatchMethodNames = new HashSet<string>(StringComparer.Ordinal)
        {
            "Prefix", "Postfix", "Transpiler", "Finalizer", "ReversePatch",
            "Prepare", "Cleanup", "Patch", "PatchAll", "TargetMethod", "TargetMethods"
        };

        protected static bool HasHarmonyAttribute(IEnumerable<CustomAttribute> attrs)
        {
            if (attrs == null) return false;
            foreach (var ca in attrs)
                if (ca.TypeFullName.IndexOf("Harmony", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        protected static bool IsHarmonyPatchMethod(MethodDef m)
        {
            if (m == null) return false;
            if (HasHarmonyAttribute(m.CustomAttributes)) return true;
            var dt = m.DeclaringType;
            while (dt != null)
            {
                if (HasHarmonyAttribute(dt.CustomAttributes)) return true;
                dt = dt.DeclaringType;
            }
            return HarmonyPatchMethodNames.Contains(m.Name.ToString());
        }

        protected bool Eligible(MethodDef m)
        {
            if (m == null || !m.HasBody) return false;
            if (ctx.GeneratedMethods.Contains(m)) return false;
            if (ctx.SkipMethods.Contains(m)) return false;
            if (ctx.VirtualizedMethods.Contains(m)) return false;
            if (IsHarmonyPatchMethod(m)) return false;
            return true;
        }

        protected IEnumerable<MethodDef> EnumerateMethods()
        {
            var seen = new HashSet<MethodDef>();
            foreach (var t in EnumerateTypes(ctx.Module))
            {
                foreach (var m in t.Methods)
                {
                    if (seen.Add(m)) yield return m;
                }
            }
        }

        public static IEnumerable<TypeDef> EnumerateTypes(ModuleDefMD module)
        {
            var seen = new HashSet<TypeDef>();
            var stack = new Stack<TypeDef>();
            foreach (var t in module.Types) stack.Push(t);
            while (stack.Count > 0)
            {
                var t = stack.Pop();
                if (!seen.Add(t)) continue;
                yield return t;
                foreach (var n in t.NestedTypes) stack.Push(n);
            }
        }

        protected static bool IsInModule(ModuleDefMD module, IMethod method)
        {
            return method is MethodDef;
        }

        protected static bool IsCorLib(IMethod method)
        {
            var mr = method as MemberRef;
            if (mr == null) return false;
            string name = mr.DeclaringType.FullName ?? "";
            if (name.StartsWith("System") || name.StartsWith("Microsoft")) return true;
            var scope = mr.DeclaringType.Scope;
            if (scope is AssemblyRefUser ar)
            {
                string an = ar.Name.ToString();
                return an == "mscorlib" || an == "System.Runtime" || an == "netstandard" ||
                       an == "System.Private.CoreLib" || an.StartsWith("System.");
            }
            return false;
        }
    }
}
