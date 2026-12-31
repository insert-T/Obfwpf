using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
class P
{
    static void Main(string[] args)
    {
        var mod = ModuleDefMD.Load(args[0]);
        string want = args.Length > 1 ? args[1] : "ComputeKey";
        foreach (var t in mod.GetTypes())
            foreach (var m in t.Methods)
            {
                if (m.Name.ToString() != want || m.Body == null) continue;
                var ins = m.Body.Instructions;
                var idx = new Dictionary<Instruction,int>();
                for (int i=0;i<ins.Count;i++) idx[ins[i]]=i;
                for (int i=0;i<ins.Count;i++)
                {
                    var instr = ins[i];
                    string extra = "";
                    var bt = instr.Operand as Instruction;
                    if (bt != null && idx.TryGetValue(bt, out int ti)) extra = "  ; -> [" + ti + "] " + bt.OpCode + " " + bt.Operand;
                    Console.WriteLine(i + ": " + instr.OpCode + " " + instr.Operand + extra);
                }
            }
    }
}
