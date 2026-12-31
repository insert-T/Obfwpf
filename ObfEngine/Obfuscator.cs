using dnlib.DotNet;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Writer;
using ObfEngine.Protections;
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace ObfEngine
{
    /// <summary>
    /// Pipeline orchestrator: load -> detect -> virtualize -> import protection ->
    /// indirect calls -> math mutation -> XOR indices -> tick -> rename ->
    /// inject runtime -> write -> anti-patch hash -> optional archive.
    /// </summary>
    public static class Obfuscator
    {
        public static ObfuscationReport Obfuscate(ObfuscationOptions options)
        {
            var report = new ObfuscationReport();
            var sw = Stopwatch.StartNew();
            report.InputPath = options.InputPath;
            report.InputFileName = Path.GetFileName(options.InputPath);

            Action<string> log = msg =>
            {
                report.Add(msg);
                try { options.LogCallback?.Invoke(msg); } catch { }
            };
            Action<string> warn = msg =>
            {
                report.Warn(msg);
                try { options.LogCallback?.Invoke("[!] " + msg); } catch { }
            };

            ModuleDefMD module = null;
            try
            {
                if (string.IsNullOrWhiteSpace(options.InputPath) || !File.Exists(options.InputPath))
                    throw new ArgumentException("Входной файл не найден: " + options.InputPath);

                log("Загрузка сборки: " + options.InputPath);
                module = ModuleDefMD.Load(options.InputPath);
                report.InputSize = new FileInfo(options.InputPath).Length;
                report.AssemblyName = module.Assembly != null ? module.Assembly.Name : "";
                report.IsStrongNamed = module.Assembly != null && module.Assembly.PublicKey != null && module.Assembly.PublicKey.Data != null && module.Assembly.PublicKey.Data.Length > 0;

                // ---- Detection (auto platform + feature scan) ----
                var analysis = AssemblyInspector.AnalyzeModule(module, options.InputPath);
                report.DetectedFramework = analysis.DetectedFramework;
                report.EntryPoint = analysis.EntryPoint;
                report.TypeCount = analysis.TypeCount;
                report.MethodCount = analysis.MethodCount;
                report.FieldCount = analysis.FieldCount;
                log("Платформа: " + analysis.DetectedFramework + (analysis.IsStrongNamed ? " (strong name)" : ""));
                log("Типов: " + analysis.TypeCount + ", методов: " + analysis.MethodCount + ", полей: " + analysis.FieldCount);
                foreach (var w in analysis.Warnings) warn(w);

                // merge detected safety flags into options (detected always on)
                var s = options.Safety;
                s.UsesReflection |= analysis.UsesReflection;
                s.UsesSerialization |= analysis.UsesSerialization;
                s.UsesWpfXaml |= analysis.UsesWpfXaml;
                s.UsesDynamicEmit |= analysis.UsesDynamicEmit;
                s.UsesLinqExpressions |= analysis.UsesLinqExpressions;
                s.UsesDependencyInjection |= analysis.UsesDependencyInjection;
                s.UsesPInvoke |= analysis.UsesPInvoke;
                s.UsesWcf |= analysis.UsesWcf;
                s.UsesCom |= analysis.UsesCom;
                s.UsesResources |= analysis.UsesResources;
                s.UsesUnity |= analysis.UsesUnity;
                s.UsesHarmony |= analysis.UsesHarmony;

                report.UsesReflection = s.UsesReflection;
                report.UsesSerialization = s.UsesSerialization;
                report.UsesWpfXaml = s.UsesWpfXaml;
                report.UsesDynamicEmit = s.UsesDynamicEmit;
                report.UsesLinqExpressions = s.UsesLinqExpressions;
                report.UsesDependencyInjection = s.UsesDependencyInjection;
                report.UsesPInvoke = s.UsesPInvoke;
                report.UsesResources = s.UsesResources;
                report.UsesUnity = s.UsesUnity;
                report.UsesHarmony = s.UsesHarmony;

                var ctx = new Ctx(module, options);
                // Collect Harmony by-name surfaces from the ORIGINAL bodies
                // before virtualization/indirect calls rewrite them (the
                // renamer runs last and would otherwise miss typeof targets
                // whose HarmonyLib calls were already rewritten).
                var harmonyPrecollect = new RenamerProtection(ctx, report);
                harmonyPrecollect.CollectHarmonyInfo(AssemblyInspector.ModuleTypes(module).ToList());
                ctx.HarmonyPrecollect = harmonyPrecollect;
                ctx.Flags = ctx.ComputeFlags();
                if (module.ManagedEntryPoint is MethodDef ep)
                    ctx.SkipMethods.Add(ep);

                bool needsRuntime = options.EmbedRuntime || options.IndirectCalls || options.Virtualize || options.ProtectImports || options.AntiDebugTick;
                if (needsRuntime)
                {
                    ctx.RuntimeBytes = ResolveRuntimeBytes(options);
                    if (ctx.RuntimeBytes == null)
                        throw new InvalidOperationException("Не найден ObfRuntime (netstandard2.0). Укажите путь в настройках или положите ObfRuntime.g.dll рядом с Obfchik.exe.");
                    log("Рантайм: " + ctx.RuntimeBytes.Length + " байт");
                }

                // tick delegate must exist before virtualized stubs reference it
                if (options.AntiDebugTick && needsRuntime)
                {
                    var df = new DelegateFactory(ctx);
                    FieldDef tickField;
                    var tickType = df.CreateAction(out tickField);
                    ctx.TickType = tickType;
                    ctx.TickField = tickField;
                }

                // ---- Protections ----
                if (options.Virtualize && options.VirtualizeOptions.Mode != VirtualizeMode.None)
                {
                    log("Виртуализация...");
                    new VirtualizationProtection(ctx, report).Run();
                    log("Виртуализировано методов: " + report.VirtualizedMethods);
                }

                if (options.ProtectImports)
                {
                    log("Защита импортов (P/Invoke)...");
                    new ImportProtection(ctx, report).Run();
                    log("Защищено импортов: " + report.ProtectedImports + ", пропущено: " + report.SkippedImports);
                }

                if (options.IndirectCalls)
                {
                    log("Косвенные вызовы...");
                    new IndirectCallsProtection(ctx, report).Run();
                    log("Косвенных вызовов: " + report.IndirectCallSites);
                }

                if (options.MutateMath)
                {
                    log("Мутация математики...");
                    new MathMutationProtection(ctx, report).Run();
                    log("Мутировано операций: " + report.MutatedOperations);
                }

                if (options.XorIndices)
                {
                    log("XOR-индексы массивов...");
                    new XorIndexProtection(ctx, report).Run();
                    log("XOR-индексов: " + report.XoredIndices);
                }

                if (options.AntiDebugTick && needsRuntime)
                {
                    log("Анти-отладка (тик)...");
                    new TickProtection(ctx, report).Run();
                }

                if (options.Rename)
                {
                    log("Переименование...");
                    new RenamerProtection(ctx, report).Run();
                    log("Переименовано: типов " + report.RenamedTypes + ", namespace " + report.RenamedNamespaces + ", методов " + report.RenamedMethods +
                        ", полей " + report.RenamedFields + ", свойств " + report.RenamedProperties +
                        ", событий " + report.RenamedEvents + ", параметров " + report.RenamedParameters +
                        ", локальных " + report.RenamedLocals);
                }

                foreach (var w in ctx.Warnings) warn(w);

                if (needsRuntime)
                {
                    log("Внедрение рантайма...");
                    new RuntimeInjector(ctx).Inject();
                }

                string outputPath = ResolveOutputPath(options);
                report.OutputPath = outputPath;
                string outDir = Path.GetDirectoryName(Path.GetFullPath(outputPath));
                if (!string.IsNullOrEmpty(outDir)) Directory.CreateDirectory(outDir);

                NormalizeInlineTypeOperands(module);

                log("Запись результата: " + outputPath);
                // dnlib memory-maps the input file, so writing over the input
                // path directly would corrupt the read. Write to a temp file
                // when the output resolves to the input path.
                string writeTarget = outputPath;
                bool sameAsInput = string.Equals(Path.GetFullPath(options.InputPath), Path.GetFullPath(outputPath), StringComparison.OrdinalIgnoreCase);
                if (sameAsInput)
                    writeTarget = outputPath + ".tmp" + Guid.NewGuid().ToString("N");
                var wo = new ModuleWriterOptions(module);
                wo.Logger = DummyLogger.NoThrowInstance;
                module.Write(writeTarget, wo);
                if (sameAsInput)
                {
                    try { module.Dispose(); } catch { }
                    module = null;
                    File.Copy(writeTarget, outputPath, true);
                    try { File.Delete(writeTarget); } catch { }
                    writeTarget = outputPath;
                }

                if (options.AntiPatch && ctx.PatchMarker != null)
                {
                    PatchGuardHash(writeTarget, ctx.PatchMarker, warn);
                }

                try { report.OutputSize = new FileInfo(outputPath).Length; } catch { }
                log("Размер: " + report.InputSize + " -> " + report.OutputSize + " байт");

                if (!string.IsNullOrWhiteSpace(options.ArchiveDirectory))
                {
                    report.ArchivePath = CreateResultArchive(options, outputPath, report);
                    log("Архив результата: " + report.ArchivePath);
                }

                report.Success = true;
            }
            catch (Exception ex)
            {
                report.Success = false;
                report.Error = ex.ToString();
                warn("Ошибка: " + ex.Message);
            }
            finally
            {
                sw.Stop();
                report.ElapsedMs = sw.ElapsedMilliseconds;
                try { module?.Dispose(); } catch { }
            }
            return report;
        }

        public static string ResolveOutputPath(ObfuscationOptions options)
        {
            string input = Path.GetFullPath(options.InputPath);
            if (options.OverwriteInput) return input;
            string dir = Path.GetDirectoryName(input);
            string name = Path.GetFileNameWithoutExtension(input) + "_obf" + Path.GetExtension(input);

            string output;
            if (string.IsNullOrWhiteSpace(options.OutputDirectory))
            {
                output = Path.Combine(dir, name);
            }
            else if (options.OutputDirectory.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                     options.OutputDirectory.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                output = Path.GetFullPath(options.OutputDirectory);
            }
            else
            {
                output = Path.Combine(Path.GetFullPath(options.OutputDirectory), name);
            }

            if (string.Equals(output, input, StringComparison.OrdinalIgnoreCase))
                output = Path.Combine(Path.GetDirectoryName(output), Path.GetFileNameWithoutExtension(output) + "_obf" + Path.GetExtension(output));
            return output;
        }

        /// <summary>
        /// Locates ObfRuntime bytes: explicit path, embedded engine resource,
        /// file next to the exe, or a repo build tree.
        /// </summary>
        public static byte[] ResolveRuntimeBytes(ObfuscationOptions options)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(options.RuntimeAssemblyPath) && File.Exists(options.RuntimeAssemblyPath))
                    return File.ReadAllBytes(options.RuntimeAssemblyPath);
            }
            catch { }

            try
            {
                var asm = typeof(Obfuscator).Assembly;
                using (var s = asm.GetManifestResourceStream("ObfRuntime.g.dll"))
                {
                    if (s != null)
                    {
                        using (var ms = new MemoryStream())
                        {
                            s.CopyTo(ms);
                            var b = ms.ToArray();
                            if (b.Length > 0) return b;
                        }
                    }
                }
            }
            catch { }

            string baseDir = AppContext.BaseDirectory;
            string[] candidates =
            {
                Path.Combine(baseDir, "ObfRuntime.g.dll"),
                Path.Combine(baseDir, "ObfRuntime.dll"),
            };
            foreach (var c in candidates)
            {
                try { if (File.Exists(c)) return File.ReadAllBytes(c); } catch { }
            }

            // walk up from the exe dir / engine assembly dir looking for build output
            var starts = new[] { baseDir, Path.GetDirectoryName(typeof(Obfuscator).Assembly.Location) ?? baseDir, Directory.GetCurrentDirectory() };
            foreach (var start in starts)
            {
                try
                {
                    var dir = new DirectoryInfo(start);
                    for (int i = 0; i < 8 && dir != null; i++, dir = dir.Parent)
                    {
                        string[] rels =
                        {
                            "ObfRuntime/bin/Release/netstandard2.0/ObfRuntime.dll",
                            "ObfRuntime/bin/Debug/netstandard2.0/ObfRuntime.dll",
                            "ObfRuntime.g.dll",
                            "ObfRuntime.dll",
                        };
                        foreach (var r in rels)
                        {
                            string p = Path.Combine(dir.FullName, r);
                            if (File.Exists(p)) return File.ReadAllBytes(p);
                        }
                    }
                }
                catch { }
            }
            return null;
        }

        /// <summary>
        /// Safety net: any InlineType instruction still carrying a bare TypeSig
        /// operand (created outside Il.I) would crash the dnlib writer with
        /// "Unable to cast ...ValueTypeSig to ...TypeSpec". Convert them all
        /// to token operands right before writing.
        /// </summary>
        private static void NormalizeInlineTypeOperands(ModuleDef module)
        {
            foreach (var type in module.GetTypes())
            {
                foreach (var method in type.Methods)
                {
                    var body = method.Body;
                    if (body == null) continue;
                    foreach (var instr in body.Instructions)
                    {
                        var ts = instr.Operand as TypeSig;
                        if (ts != null && instr.OpCode.OperandType == dnlib.DotNet.Emit.OperandType.InlineType)
                            instr.Operand = Il.ToTokenOperand(ts);

                        // Widen ALL short branches to their long forms before
                        // writing. Protections insert instructions, which can
                        // push a short branch (br.s/ble.s/...) beyond the
                        // +/-127 byte range; the dnlib writer then emits a
                        // truncated displacement (and the error is swallowed
                        // by DummyLogger.NoThrowInstance), silently corrupting
                        // the jump target. Long forms always fit.
                        switch (instr.OpCode.Code)
                        {
                            case Code.Br_S: instr.OpCode = OpCodes.Br; break;
                            case Code.Beq_S: instr.OpCode = OpCodes.Beq; break;
                            case Code.Bge_S: instr.OpCode = OpCodes.Bge; break;
                            case Code.Bge_Un_S: instr.OpCode = OpCodes.Bge_Un; break;
                            case Code.Bgt_S: instr.OpCode = OpCodes.Bgt; break;
                            case Code.Bgt_Un_S: instr.OpCode = OpCodes.Bgt_Un; break;
                            case Code.Ble_S: instr.OpCode = OpCodes.Ble; break;
                            case Code.Ble_Un_S: instr.OpCode = OpCodes.Ble_Un; break;
                            case Code.Blt_S: instr.OpCode = OpCodes.Blt; break;
                            case Code.Blt_Un_S: instr.OpCode = OpCodes.Blt_Un; break;
                            case Code.Bne_Un_S: instr.OpCode = OpCodes.Bne_Un; break;
                            case Code.Brfalse_S: instr.OpCode = OpCodes.Brfalse; break;
                            case Code.Brtrue_S: instr.OpCode = OpCodes.Brtrue; break;
                            case Code.Leave_S: instr.OpCode = OpCodes.Leave; break;
                        }
                    }
                }
            }
        }

        private static void PatchGuardHash(string outputPath, byte[] marker, Action<string> warn)
        {
            try
            {
                byte[] file = File.ReadAllBytes(outputPath);
                int idx = IndexOf(file, marker);
                if (idx < 0 || idx + 48 > file.Length)
                {
                    warn("Anti-patch: маркер не найден в выходном файле, хэш не записан.");
                    return;
                }
                byte[] copy = (byte[])file.Clone();
                for (int i = 0; i < 32; i++) copy[idx + 16 + i] = 0;
                byte[] hash;
                using (var sha = SHA256.Create()) hash = sha.ComputeHash(copy);
                Array.Copy(hash, 0, file, idx + 16, 32);
                File.WriteAllBytes(outputPath, file);
            }
            catch (Exception ex)
            {
                warn("Anti-patch: не удалось записать хэш: " + ex.Message);
            }
        }

        private static int IndexOf(byte[] data, byte[] pattern)
        {
            if (pattern == null || pattern.Length == 0 || data.Length < pattern.Length) return -1;
            int limit = data.Length - pattern.Length;
            for (int i = 0; i <= limit; i++)
            {
                bool ok = true;
                for (int j = 0; j < pattern.Length; j++)
                    if (data[i + j] != pattern[j]) { ok = false; break; }
                if (ok) return i;
            }
            return -1;
        }

        private static string CreateResultArchive(ObfuscationOptions options, string outputPath, ObfuscationReport report)
        {
            string name = string.IsNullOrWhiteSpace(options.ArchiveName) ? "OBF1234" : options.ArchiveName.Trim();
            if (!name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)) name += ".zip";
            string dir = Path.GetFullPath(options.ArchiveDirectory);
            Directory.CreateDirectory(dir);
            string zipPath = Path.Combine(dir, name);
            if (File.Exists(zipPath)) File.Delete(zipPath);
            using (var fs = new FileStream(zipPath, FileMode.CreateNew))
            using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
            {
                var entry = zip.CreateEntry(Path.GetFileName(outputPath));
                using (var es = entry.Open())
                using (var src = new FileStream(outputPath, FileMode.Open, FileAccess.Read))
                    src.CopyTo(es);

                var rentry = zip.CreateEntry("obfuscation-report.txt");
                using (var ws = new StreamWriter(rentry.Open(), Encoding.UTF8))
                {
                    ws.WriteLine("Obfchik report");
                    ws.WriteLine("Input: " + report.InputPath);
                    ws.WriteLine("Output: " + report.OutputPath);
                    ws.WriteLine("Framework: " + report.DetectedFramework);
                    ws.WriteLine("Renamed types/methods/fields: " + report.RenamedTypes + "/" + report.RenamedMethods + "/" + report.RenamedFields);
                    ws.WriteLine("Indirect calls: " + report.IndirectCallSites);
                    ws.WriteLine("Mutated operations: " + report.MutatedOperations);
                    ws.WriteLine("XOR indices: " + report.XoredIndices);
                    ws.WriteLine("Virtualized methods: " + report.VirtualizedMethods);
                    ws.WriteLine("Protected imports: " + report.ProtectedImports);
                    ws.WriteLine("Elapsed ms: " + report.ElapsedMs);
                }
            }
            return zipPath;
        }
    }
}
