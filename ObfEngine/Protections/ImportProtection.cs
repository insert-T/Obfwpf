using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace ObfEngine.Protections
{
    /// <summary>
    /// Hides P/Invoke imports: the plain ImplMap (DLL name + entry point) is
    /// removed, the method becomes a managed stub that forwards through a
    /// generated delegate bound at startup from encrypted strings
    /// (see ObfRuntime.Bootstrap.BindNative).
    /// </summary>
    public class ImportProtection : ProtectionBase
    {
        private readonly DelegateFactory factory;
        private int idCounter;

        public ImportProtection(Ctx ctx, ObfuscationReport report) : base(ctx, report)
        {
            factory = new DelegateFactory(ctx);
        }

        public override void Run()
        {
            var methods = new List<MethodDef>();
            foreach (var t in EnumerateTypes(ctx.Module))
                foreach (var m in t.Methods)
                    if (m.ImplMap != null) methods.Add(m);

            foreach (var m in methods)
            {
                try
                {
                    if (!ConvertOne(m))
                        report.SkippedImports++;
                }
                catch (Exception ex)
                {
                    report.SkippedImports++;
                    ctx.Warn("Защита импорта пропущена для " + m.FullName + ": " + ex.Message);
                }
            }
        }

        private bool ConvertOne(MethodDef m)
        {
            if (m.GenericParameters.Count > 0) return false;
            if (m.DeclaringType != null && m.DeclaringType.GenericParameters.Count > 0) return false;
            if (m.MethodSig.IsVarArg) return false;

            var impl = m.ImplMap;
            string dll = impl.Module != null && (object)impl.Module.Name != null ? impl.Module.Name.ToString() : "";
            string entry = (object)impl.Name != null ? impl.Name.ToString() : m.Name.ToString();
            if (entry.Length == 0) entry = m.Name.ToString();
            if (dll.Length == 0 || entry.Length == 0) return false;

            var paramTypes = new List<TypeSig>(m.MethodSig.Params);
            FieldDef field;
            var delType = factory.Create(paramTypes, m.MethodSig.RetType, out field);
            AddUnmanagedFunctionPointer(delType, impl);

            ctx.Natives.Add(new NativeReq
            {
                Id = ++idCounter,
                DelType = delType,
                Field = field,
                DllEnc = StrEnc.Enc(dll, ctx.Rnd),
                EntryEnc = StrEnc.Enc(entry, ctx.Rnd),
            });

            var invoke = delType.Methods.First(x => x.Name == "Invoke");
            var body = new CilBody();
            body.Instructions.Add(Instruction.Create(OpCodes.Ldsfld, field));
            for (int i = 0; i < m.Parameters.Count; i++)
                body.Instructions.Add(Instruction.Create(OpCodes.Ldarg, m.Parameters[i]));
            body.Instructions.Add(Instruction.Create(OpCodes.Callvirt, invoke));
            body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            body.MaxStack = 32;
            body.KeepOldMaxStack = true;

            m.ImplMap = null;
            m.ImplAttributes = MethodImplAttributes.IL | MethodImplAttributes.Managed;
            m.Body = body;

            // strip DllImport etc. attributes that leak the target
            var toRemove = new List<CustomAttribute>();
            foreach (var ca in m.CustomAttributes)
            {
                string n = ca.TypeFullName;
                if (n.Contains("DllImport") || n.Contains("PreserveSig") || n.Contains("DefaultDllImportSearchPaths"))
                    toRemove.Add(ca);
            }
            foreach (var ca in toRemove) m.CustomAttributes.Remove(ca);

            ctx.SkipMethods.Add(m);
            report.ProtectedImports++;
            return true;
        }

        private void AddUnmanagedFunctionPointer(TypeDef delType, ImplMap impl)
        {
            try
            {
                var module = ctx.Module;
                var enumType = ctx.CorType("System.Runtime.InteropServices", "CallingConvention");
                var ctor = new MemberRefUser(module, ".ctor",
                    MethodSig.CreateInstance(module.CorLibTypes.Void, new ValueTypeSig(enumType)),
                    ctx.CorType("System.Runtime.InteropServices", "UnmanagedFunctionPointerAttribute"));
                var attr = new CustomAttribute(ctor);
                int cc = 0; // CallingConvention.Winapi (platform default)
                try
                {
                    if (impl.IsCallConvCdecl) cc = 1;
                    else if (impl.IsCallConvStdcall) cc = 2;
                    else if (impl.IsCallConvThiscall) cc = 3;
                    else if (impl.IsCallConvFastcall) cc = 4;
                }
                catch { }
                attr.ConstructorArguments.Add(new CAArgument(new ValueTypeSig(enumType), cc));
                delType.CustomAttributes.Add(attr);
            }
            catch
            {
                // attribute is best-effort; default delegate calling convention applies
            }
        }
    }
}
