using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace ObfEngine
{
    public class AssemblyAnalysis
    {
        public string InputPath = "";
        public string AssemblyName = "";
        public string DetectedFramework = "";
        public string EntryPoint = "";
        public bool IsStrongNamed;
        public bool IsExe;
        public int TypeCount;
        public int MethodCount;
        public int FieldCount;
        public int ResourceCount;
        public long FileSize;

        public bool UsesReflection;
        public bool UsesSerialization;
        public bool UsesWpfXaml;
        public bool UsesDynamicEmit;
        public bool UsesLinqExpressions;
        public bool UsesDependencyInjection;
        public bool UsesPInvoke;
        public bool UsesWcf;
        public bool UsesCom;
        public bool UsesResources;
        public bool UsesUnity;
        public bool UsesHarmony;

        public List<string> Warnings = new List<string>();
        public List<string> AssemblyRefs = new List<string>();
    }

    /// <summary>
    /// Detects platform/framework and "tricky" features (reflection, serialization,
    /// WPF/XAML, dynamic emit, DI, P/Invoke, resources) so the GUI can pre-check
    /// the safety options automatically.
    /// </summary>
    public static class AssemblyInspector
    {
        public static AssemblyAnalysis AnalyzeFile(string path)
        {
            var module = ModuleDefMD.Load(path);
            try
            {
                return AnalyzeModule(module, path);
            }
            finally
            {
                module.Dispose();
            }
        }

        public static AssemblyAnalysis AnalyzeModule(ModuleDefMD module, string path)
        {
            var a = new AssemblyAnalysis();
            a.InputPath = path;
            try { a.FileSize = new FileInfo(path).Length; } catch { }
            a.AssemblyName = module.Assembly != null ? module.Assembly.Name : "";
            a.IsStrongNamed = module.Assembly != null && module.Assembly.PublicKey != null && module.Assembly.PublicKey.Data != null && module.Assembly.PublicKey.Data.Length > 0;
            a.ResourceCount = module.Resources.Count;

            var asmRefs = new List<string>();
            foreach (var r in module.GetAssemblyRefs())
                asmRefs.Add(r.Name.ToString());
            a.AssemblyRefs = asmRefs;

            a.DetectedFramework = DetectFramework(module, asmRefs);
            a.IsExe = module.ManagedEntryPoint != null;
            var ep = module.ManagedEntryPoint as MethodDef;
            if (ep != null)
                a.EntryPoint = ep.FullName;

            int types = 0, methods = 0, fields = 0;
            foreach (var t in ModuleTypes(module))
            {
                types++;
                methods += t.Methods.Count;
                fields += t.Fields.Count;

                if (HasAttr(t.CustomAttributes, "SerializableAttribute") || HasAttr(t.CustomAttributes, "DataContractAttribute"))
                    a.UsesSerialization = true;
                foreach (var ca in t.CustomAttributes)
                {
                    if (ca.TypeFullName.IndexOf("Harmony", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        a.UsesHarmony = true;
                        a.UsesReflection = true;
                    }
                }
                if (HasAttr(t.CustomAttributes, "ComImportAttribute") || HasAttr(t.CustomAttributes, "GuidAttribute"))
                    a.UsesCom = true;
                if (t.BaseType != null && (t.BaseType.FullName.StartsWith("System.Windows") ||
                    t.BaseType.FullName.Contains("PresentationFramework")))
                    a.UsesWpfXaml = true;

                foreach (var m in t.Methods)
                {
                    if (m.ImplMap != null) a.UsesPInvoke = true;
                    foreach (var ca in m.CustomAttributes)
                    {
                        string n = ca.TypeFullName;
                        if (n.Contains("DllImport")) a.UsesPInvoke = true;
                        if (n.IndexOf("Harmony", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            a.UsesHarmony = true;
                            a.UsesReflection = true;
                        }
                    }
                    if (!m.HasBody) continue;
                    foreach (var instr in m.Body.Instructions)
                    {
                        InspectOperand(instr.Operand, a);
                    }
                }
                foreach (var f in t.Fields)
                {
                    if (HasAttr(f.CustomAttributes, "SerializableAttribute")) a.UsesSerialization = true;
                }
            }
            a.TypeCount = types;
            a.MethodCount = methods;
            a.FieldCount = fields;
            a.UsesResources = a.ResourceCount > 0;

            foreach (var res in module.Resources)
            {
                string n = res.Name.ToString();
                if (n.EndsWith(".baml", StringComparison.OrdinalIgnoreCase) ||
                    n.EndsWith(".xaml", StringComparison.OrdinalIgnoreCase) ||
                    n.Contains("Presentation"))
                    a.UsesWpfXaml = true;
            }

            foreach (var rn in asmRefs)
            {
                if (rn.Contains("PresentationFramework") || rn.Contains("System.Xaml") || rn.Contains("PresentationCore"))
                    a.UsesWpfXaml = true;
                if (rn.Contains("Xml.Serialization") || rn.Contains("Runtime.Serialization"))
                    a.UsesSerialization = true;
                if (rn.Contains("DependencyInjection"))
                    a.UsesDependencyInjection = true;
                if (rn.Contains("ServiceModel"))
                    a.UsesWcf = true;
                if (rn.Contains("Interop") || rn.EndsWith(".COM"))
                    a.UsesCom = true;
                if (rn.IndexOf("Harmony", StringComparison.OrdinalIgnoreCase) >= 0)
                    a.UsesHarmony = true;
                if (rn.StartsWith("UnityEngine") || rn.Contains("BepInEx") || rn.Contains("Harmony"))
                {
                    a.UsesUnity = true;
                    // Mods routinely resolve members by string name (Harmony,
                    // AccessTools): treat them as reflection-sensitive.
                    a.UsesReflection = true;
                }
            }

            if (a.IsStrongNamed)
                a.Warnings.Add("Сборка подписана строгой подписью (strong name): после обфускации подпись будет потеряна, понадобится повторная подпись своим ключом.");
            if (a.UsesReflection)
                a.Warnings.Add("Обнаружено использование рефлексии: публичные имена будут сохранены, переименование типов отключено.");
            if (a.UsesSerialization)
                a.Warnings.Add("Обнаружена сериализация: переименование сериализуемых типов отключено.");
            if (a.UsesWpfXaml)
                a.Warnings.Add("Обнаружен WPF/XAML: безопасный режим для XAML-типов включён.");
            if (a.UsesPInvoke)
                a.Warnings.Add("Обнаружены P/Invoke импорты: защита импортов замаскирует DLL и точки входа.");
            if (a.UsesUnity)
                a.Warnings.Add("Обнаружен Unity/BepInEx-мод: методы-сообщения Unity (Awake, Start, Update, OnGUI и др.) и поля MonoBehaviour не переименовываются - Unity вызывает их по имени.");
            if (a.UsesHarmony)
                a.Warnings.Add("Обнаружен Harmony: методы-патчи (Prefix/Postfix/Transpiler и т.д.), цели патчей и имена, используемые в строковых ссылках (AccessTools/GetMethod/Traverse), не переименовываются - Harmony ищет их по имени.");
            if (a.IsExe)
                a.Warnings.Add("Это исполняемый файл (EXE) с точкой входа: точка входа исключена из виртуализации.");
            return a;
        }

        private static void InspectOperand(object operand, AssemblyAnalysis a)
        {
            var mr = operand as MemberRef;
            if (mr != null)
            {
                string full = mr.DeclaringType.FullName ?? "";
                string method = mr.Name.ToString();
                if (full.StartsWith("System.Reflection") || full == "System.Activator" || full == "System.Type" || full == "System.Assembly")
                {
                    if (full.Contains("Emit"))
                        a.UsesDynamicEmit = true;
                    else
                        a.UsesReflection = true;
                }
                if (method == "GetMethod" || method == "GetProperty" || method == "GetField" ||
                    method == "GetType" || method == "GetTypes" || method == "CreateInstance" ||
                    method == "Invoke" || method == "Load" || method == "GetCustomAttribute" ||
                    method == "GetCustomAttributes")
                    a.UsesReflection = true;
                if (full.Contains("System.Linq.Expressions"))
                    a.UsesLinqExpressions = true;
                if (full.Contains("BinaryFormatter") || full.Contains("SoapFormatter") ||
                    full.Contains("NetDataContractSerializer") || full.Contains("ObjectStateFormatter"))
                    a.UsesSerialization = true;
                return;
            }
            var md = operand as MethodDef;
            if (md != null)
            {
                string full = md.DeclaringType != null ? md.DeclaringType.FullName : "";
                if (full.Contains("System.Reflection.Emit")) a.UsesDynamicEmit = true;
                if (full.Contains("System.Linq.Expressions")) a.UsesLinqExpressions = true;
            }
        }

        private static string DetectFramework(ModuleDefMD module, List<string> refs)
        {
            // TargetFrameworkAttribute on the assembly is the most reliable signal.
            if (module.Assembly != null)
            {
                foreach (var ca in module.Assembly.CustomAttributes)
                {
                    if (ca.TypeFullName.Contains("TargetFrameworkAttribute") && ca.ConstructorArguments.Count > 0)
                    {
                        var arg = ca.ConstructorArguments[0].Value;
                        if (arg != null) return arg.ToString();
                    }
                }
            }
            if (refs.Any(r => r == "System.Private.CoreLib"))
                return ".NET (Core) 5+";
            if (refs.Any(r => r == "netstandard"))
            {
                foreach (var r in module.GetAssemblyRefs())
                {
                    if (r.Name.ToString() == "netstandard")
                        return "netstandard " + r.Version;
                }
                return "netstandard";
            }
            if (refs.Any(r => r == "mscorlib"))
            {
                foreach (var r in module.GetAssemblyRefs())
                {
                    if (r.Name.ToString() == "mscorlib")
                        return ".NET Framework " + r.Version.Major + ".x (mscorlib " + r.Version + ")";
                }
                return ".NET Framework";
            }
            if (refs.Any(r => r == "System.Runtime"))
                return ".NET Standard / .NET Core";
            return "неизвестная платформа";
        }

        private static bool HasAttr(IEnumerable<CustomAttribute> provider, string suffix)
        {
            foreach (var ca in provider)
            {
                if (ca.TypeFullName.EndsWith(suffix, StringComparison.Ordinal)) return true;
            }
            return false;
        }

        public static IEnumerable<TypeDef> ModuleTypes(ModuleDefMD module)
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
    }
}
