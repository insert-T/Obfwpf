using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System.Linq;

namespace ObfEngine.Protections
{
    /// <summary>
    /// Inserts a periodic anti-debug tick call at the start of eligible methods.
    /// The tick delegate is bound to ObfRuntime.Bootstrap.Tick at startup.
    /// </summary>
    public class TickProtection : ProtectionBase
    {
        public TickProtection(Ctx ctx, ObfuscationReport report) : base(ctx, report) { }

        public override void Run()
        {
            if (ctx.TickType == null || ctx.TickField == null) return;
            var invoke = ctx.TickType.Methods.First(x => x.Name == "Invoke");

            foreach (var m in EnumerateMethods())
            {
                if (!Eligible(m)) continue;
                if (m.Name == ".cctor") continue;
                if (m.DeclaringType != null && m.DeclaringType.IsGlobalModuleType) continue;
                if (m.Body.Instructions.Count == 0) continue;

                var first = m.Body.Instructions[0];
                m.Body.Instructions.Insert(0, Instruction.Create(OpCodes.Ldsfld, ctx.TickField));
                m.Body.Instructions.Insert(1, Instruction.Create(OpCodes.Callvirt, invoke));
                // note: branches to the original first instruction skip the tick - acceptable for a periodic check
                _ = first;
            }
        }
    }
}
