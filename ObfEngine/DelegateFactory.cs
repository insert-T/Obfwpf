using dnlib.DotNet;
using System.Collections.Generic;
using System.Linq;

namespace ObfEngine
{
    /// <summary>
    /// Creates delegate types (and a static handle field) inside the target module.
    /// Delegate methods are Runtime-implemented, exactly like C# delegate types.
    /// </summary>
    public class DelegateFactory
    {
        private readonly Ctx ctx;

        public DelegateFactory(Ctx c)
        {
            ctx = c;
        }

        public TypeDef Create(IList<TypeSig> paramTypes, TypeSig retType, out FieldDef handleField)
        {
            string name = ctx.UniqueName("D");
            var t = new TypeDefUser(ctx.GeneratedNamespace, name, ctx.CorType("System", "MulticastDelegate"));
            t.Attributes = TypeAttributes.Class | TypeAttributes.NotPublic | TypeAttributes.AutoLayout |
                           TypeAttributes.AnsiClass | TypeAttributes.Sealed | TypeAttributes.Serializable;

            var ctor = new MethodDefUser(".ctor",
                MethodSig.CreateInstance(ctx.Module.CorLibTypes.Void, ctx.Module.CorLibTypes.Object, ctx.Module.CorLibTypes.IntPtr),
                MethodAttributes.Public | MethodAttributes.HideBySig | MethodAttributes.SpecialName | MethodAttributes.RTSpecialName);
            ctor.ImplAttributes = MethodImplAttributes.Runtime;
            t.Methods.Add(ctor);

            var invoke = new MethodDefUser("Invoke",
                MethodSig.CreateInstance(retType, paramTypes.ToArray()),
                MethodAttributes.Public | MethodAttributes.HideBySig | MethodAttributes.Virtual | MethodAttributes.NewSlot);
            invoke.ImplAttributes = MethodImplAttributes.Runtime;
            t.Methods.Add(invoke);

            handleField = new FieldDefUser(ctx.UniqueName("H"), new FieldSig(t.ToTypeSig()), FieldAttributes.Public | FieldAttributes.Static);
            t.Fields.Add(handleField);

            ctx.Module.Types.Add(t);
            ctx.GeneratedTypes.Add(t);
            ctx.GeneratedFields.Add(handleField);
            ctx.GeneratedMethods.Add(ctor);
            ctx.GeneratedMethods.Add(invoke);
            return t;
        }

        /// <summary>Creates a parameterless delegate type (void return) used for ticks.</summary>
        public TypeDef CreateAction(out FieldDef handleField)
        {
            return Create(new TypeSig[0], ctx.Module.CorLibTypes.Void, out handleField);
        }
    }
}
