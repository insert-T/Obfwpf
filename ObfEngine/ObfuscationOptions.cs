using System;

namespace ObfEngine
{
    public enum ReactionMode
    {
        FailFast = 0,
        KillProcess = 1,
        Throw = 2,
        Ignore = 3,
    }

    public enum VirtualizeMode
    {
        None = 0,
        KeyMethods = 1,
        AllSupported = 2,
    }

    public class RenameOptions
    {
        // Hard maximum generated-identifier length (slider ceiling in the GUI).
        public const int MaxLength = 156;

        public string Alphabet = "Il1O0oS5";
        public int Length = 9;
        public bool RenameTypes = true;
        public bool RenameMethods = true;
        public bool RenameFields = true;
        public bool RenameProperties = true;
        public bool RenameEvents = true;
        public bool RenameParameters = true;
        public bool RenameLocals = true;
        public bool RenamePublicMembers = false;
        public bool RenameNamespaces = false;
        // Force: rename even public API members and ignore reflection-mode
        // restrictions (types included). Dangerous for reflection-heavy mods,
        // but makes the obfuscation total when the user asks for it.
        public bool Force = false;
        public int Seed = 0x5F3759DF;
    }

    public class VirtualizeOptions
    {
        public VirtualizeMode Mode = VirtualizeMode.KeyMethods;
        public int MinIlSize = 40;
        public int MaxMethods = 64;
        public bool IncludeConstructors = false;
        public string IncludeMask = "";
        public string ExcludeMask = "";
        public int Seed = 0x1337;
    }

    public class SafetyOptions
    {
        // Detected / user-confirmed nuances of the target DLL.
        public bool UsesReflection = false;
        public bool UsesSerialization = false;
        public bool UsesWpfXaml = false;
        public bool UsesDynamicEmit = false;
        public bool UsesLinqExpressions = false;
        public bool UsesDependencyInjection = false;
        public bool UsesPInvoke = false;
        public bool UsesWcf = false;
        public bool UsesCom = false;
        public bool UsesResources = false;
        public bool UsesUnity = false; // Unity/BepInEx/Harmony mod detected
        public bool UsesHarmony = false; // Harmony patches detected

        // Master switch: keep public API names (recommended for mod DLLs).
        public bool KeepPublicApi = true;
    }

    public class ObfuscationOptions
    {
        public string InputPath = "";
        public string OutputDirectory = "";
        public string ArchiveDirectory = "";
        public string ArchiveName = "OBF1234";
        public string RuntimeAssemblyPath = "";

        public bool Rename = true;
        public RenameOptions RenameOptions = new RenameOptions();

        public bool IndirectCalls = true;
        public bool IndirectCallsIncludeExternal = false;

        public bool MutateMath = true;
        // Math mutation complexity 1..5 (more identity layers = more ops).
        public int MathMutationLevel = 1;
        public bool XorIndices = true;

        public bool Virtualize = true;
        public VirtualizeOptions VirtualizeOptions = new VirtualizeOptions();

        public bool ProtectImports = true;

        public bool AntiDebug = true;
        public bool AntiVm = true;
        public bool AntiPatch = true;
        public bool AntiDebugTick = false;
        public ReactionMode Reaction = ReactionMode.FailFast;

        public bool EmbedRuntime = true;
        public bool OverwriteInput = false;
        public int Seed = 0x0BFC0;

        public SafetyOptions Safety = new SafetyOptions();

        // Optional live log sink (GUI progress output).
        public Action<string> LogCallback;

        public static ObfuscationOptions CreateDefault()
        {
            return new ObfuscationOptions();
        }
    }
}
