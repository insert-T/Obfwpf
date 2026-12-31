using dnlib.DotNet;
using System;
using System.Collections.Generic;
using System.Text;

namespace ObfEngine
{
    public class Ctx
    {
        public ModuleDefMD Module;
        public ObfuscationOptions Options;
        public Random Rnd;

        public List<string> Log = new List<string>();
        public List<string> Warnings = new List<string>();

        public HashSet<MethodDef> GeneratedMethods = new HashSet<MethodDef>();
        public HashSet<FieldDef> GeneratedFields = new HashSet<FieldDef>();
        public HashSet<TypeDef> GeneratedTypes = new HashSet<TypeDef>();
        public HashSet<MethodDef> SkipMethods = new HashSet<MethodDef>();
        public HashSet<MethodDef> VirtualizedMethods = new HashSet<MethodDef>();
        // RenamerProtection instance that already collected Harmony by-name
        // info from the ORIGINAL bodies (before virt/indirect rewrites them).
        public ObfEngine.Protections.RenamerProtection HarmonyPrecollect;

        public List<BindingReq> Bindings = new List<BindingReq>();
        public List<CodeReq> Codes = new List<CodeReq>();
        public List<NativeReq> Natives = new List<NativeReq>();
        public List<VmBindReq> VmBinds = new List<VmBindReq>();

        public int Counter;
        public TypeDef BootType;
        public MethodDef BootMethod;
        public TypeDef VmRunnerType;
        public FieldDef VmRunnerField;
        public TypeDef TickType;
        public FieldDef TickField;
        public int Flags;
        public byte[] RuntimeBytes;
        public byte[] PatchMarker;

        public Ctx(ModuleDefMD module, ObfuscationOptions options)
        {
            Module = module;
            Options = options;
            Rnd = new Random(options.Seed);
        }

        public TypeRef CorType(string ns, string name)
        {
            return Module.CorLibTypes.GetTypeRef(ns, name);
        }

        public MemberRefUser CorMethod(string typeName, string method, MethodSig sig)
        {
            return CorMethod("System", typeName, method, sig);
        }

        public MemberRefUser CorMethod(string ns, string typeName, string method, MethodSig sig)
        {
            return new MemberRefUser(Module, method, sig, CorType(ns, typeName));
        }

        // Alphabet (from RenameOptions) sanitized to valid identifier chars,
        // shared by every generated name in the output assembly: renamed
        // members, generated types/fields and the runtime namespace.
        private string _alphaAll;
        private string _alphaLetters;
        private bool _alphaInit;
        private readonly HashSet<string> _usedGeneratedNames = new HashSet<string>(StringComparer.Ordinal);
        private string _generatedNamespace;

        private void InitAlphabet()
        {
            if (_alphaInit) return;
            _alphaInit = true;
            string raw = Options != null && Options.RenameOptions != null ? Options.RenameOptions.Alphabet : null;
            var seen = new HashSet<char>();
            var all = new StringBuilder();
            var letters = new StringBuilder();
            foreach (char c in (raw ?? ""))
            {
                if (!char.IsLetterOrDigit(c) && c != '_') continue;
                if (!seen.Add(c)) continue;
                all.Append(c);
                if (char.IsLetter(c) || c == '_') letters.Append(c);
            }
            _alphaAll = all.Length > 0 ? all.ToString() : "Il1O0oS5";
            _alphaLetters = letters.Length > 0 ? letters.ToString() : "IlOoS";
            try
            {
                foreach (var t in Module.GetTypes())
                    _usedGeneratedNames.Add(t.Name.ToString());
            }
            catch { }
        }

        public string AlphabetAll { get { InitAlphabet(); return _alphaAll; } }
        public string AlphabetLetters { get { InitAlphabet(); return _alphaLetters; } }

        /// <summary>Namespace of all engine-generated types, built from the user alphabet.</summary>
        public string GeneratedNamespace
        {
            get
            {
                InitAlphabet();
                if (_generatedNamespace == null) _generatedNamespace = GenIdent();
                return _generatedNamespace;
            }
        }

        private string GenIdent()
        {
            int len = Options != null && Options.RenameOptions != null ? Options.RenameOptions.Length : 9;
            len = Math.Max(3, Math.Min(RenameOptions.MaxLength, len));
            for (int attempt = 0; attempt < 500; attempt++)
            {
                var sb = new StringBuilder(len);
                sb.Append(_alphaLetters[Rnd.Next(_alphaLetters.Length)]);
                for (int i = 1; i < len; i++) sb.Append(_alphaAll[Rnd.Next(_alphaAll.Length)]);
                string s = sb.ToString();
                if (_usedGeneratedNames.Add(s)) return s;
            }
            if (_alphaAll.Length == 1) return "X" + (Counter++).ToString("X");
            // Fallback: mutate the tail so the length stays exact.
            for (int suffix = 0; ; suffix++)
            {
                var sb2 = new StringBuilder(len);
                sb2.Append(_alphaLetters[Rnd.Next(_alphaLetters.Length)]);
                for (int i = 1; i < len; i++) sb2.Append(_alphaAll[Rnd.Next(_alphaAll.Length)]);
                char[] chars = sb2.ToString().ToCharArray();
                int n = suffix;
                for (int pos = len - 1; pos >= 0 && n > 0; pos--)
                {
                    int idx = _alphaAll.IndexOf(chars[pos]);
                    if (idx < 0) idx = 0;
                    int ni = idx + (n % _alphaAll.Length);
                    n /= _alphaAll.Length;
                    if (ni >= _alphaAll.Length) { ni -= _alphaAll.Length; n++; }
                    chars[pos] = _alphaAll[ni];
                }
                string s2 = new string(chars);
                if (_usedGeneratedNames.Add(s2)) return s2;
            }
        }

        public string UniqueName(string prefix)
        {
            // The prefix argument is kept for call-site compatibility; names
            // are now generated purely from the configured alphabet.
            InitAlphabet();
            return GenIdent();
        }

        public void LogMsg(string s)
        {
            Log.Add(s);
        }

        public void Warn(string s)
        {
            Warnings.Add(s);
        }

        public int ComputeFlags()
        {
            int f = 0;
            if (Options.AntiDebug) f |= 1;
            if (Options.AntiVm) f |= 2;
            if (Options.AntiPatch) f |= 4;
            f |= ((int)Options.Reaction & 0xF) << 8;
            return f;
        }
    }

    public class BindingReq
    {
        public object MethodOperand;
        public TypeDef DelType;
        public FieldDef Field;
    }

    public class VmBindReq
    {
        public int Index;
        public object Operand; // IMethod / IField / ITypeDefOrRef
    }

    public class CodeReq
    {
        public FieldDef Field;
        public string Base64;
    }

    public class NativeReq
    {
        public int Id;
        public TypeDef DelType;
        public FieldDef Field;
        public string DllEnc;
        public string EntryEnc;
    }
}
