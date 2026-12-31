using System;
using System.Collections.Generic;

namespace ObfEngine
{
    public class ObfuscationReport
    {
        public bool Success;
        public string Error = "";
        public long ElapsedMs;

        public string InputPath = "";
        public string InputFileName = "";
        public string OutputPath = "";
        public string ArchivePath = "";

        public string AssemblyName = "";
        public string DetectedFramework = "";
        public bool IsStrongNamed;
        public int TypeCount;
        public int MethodCount;
        public int FieldCount;
        public long InputSize;
        public long OutputSize;

        public bool UsesReflection;
        public bool UsesSerialization;
        public bool UsesWpfXaml;
        public bool UsesDynamicEmit;
        public bool UsesLinqExpressions;
        public bool UsesDependencyInjection;
        public bool UsesPInvoke;
        public bool UsesResources;
        public bool UsesUnity;
        public bool UsesHarmony;
        public string EntryPoint = "";

        public int RenamedTypes;
        public int RenamedMethods;
        public int RenamedFields;
        public int RenamedProperties;
        public int RenamedEvents;
        public int RenamedParameters;
        public int RenamedLocals;
        public int RenamedNamespaces;

        public int IndirectCallSites;
        public int MutatedOperations;
        public int XoredIndices;
        public int VirtualizedMethods;
        public int SkippedVirtualization;
        public int ProtectedImports;
        public int SkippedImports;

        public List<string> Log = new List<string>();
        public List<string> Warnings = new List<string>();

        public void Add(string msg) => Log.Add(msg);
        public void Warn(string msg) => Warnings.Add(msg);
    }
}
