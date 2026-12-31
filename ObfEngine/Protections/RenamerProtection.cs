using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace ObfEngine.Protections
{
    /// <summary>
    /// Renames types/methods/fields/properties/events/parameters using a
    /// user-configurable alphabet and length. Safety rules preserve public
    /// API (unless explicitly allowed), special names, entry point,
    /// compiler-generated members and reflection-sensitive declarations.
    /// Virtual/interface methods are renamed consistently by name+signature
    /// groups so overrides keep matching names.
    /// </summary>
    public class RenamerProtection : ProtectionBase
    {
        // Unity invokes these "magic" methods BY NAME (MonoBehaviour messages,
        // physics/collision callbacks, GUI and lifecycle hooks). Renaming them
        // silently disables the code (no errors, nothing ever runs), so they
        // are never renamed - not even in Force mode.
        private static readonly HashSet<string> UnityMagicMethods = new HashSet<string>(StringComparer.Ordinal)
        {
            "Awake", "Start", "Update", "FixedUpdate", "LateUpdate", "OnEnable", "OnDisable", "OnDestroy",
            "OnGUI", "OnValidate", "Reset", "OnApplicationQuit", "OnApplicationPause", "OnApplicationFocus",
            "OnMouseDown", "OnMouseUp", "OnMouseDrag", "OnMouseEnter", "OnMouseExit", "OnMouseOver", "OnMouseUpAsButton",
            "OnTriggerEnter", "OnTriggerStay", "OnTriggerExit", "OnTriggerEnter2D", "OnTriggerStay2D", "OnTriggerExit2D",
            "OnCollisionEnter", "OnCollisionStay", "OnCollisionExit", "OnCollisionEnter2D", "OnCollisionStay2D", "OnCollisionExit2D",
            "OnParticleCollision", "OnParticleTrigger", "OnParticleSystemStopped",
            "OnControllerColliderHit", "OnJointBreak", "OnAnimatorMove", "OnAnimatorIK", "OnAudioFilterRead",
            "OnPreRender", "OnPostRender", "OnRenderImage", "OnPreCull", "OnBecameVisible", "OnBecameInvisible",
            "OnWillRenderObject", "OnCullStateChanged", "OnDrawGizmos", "OnDrawGizmosSelected",
            "OnRectTransformDimensionsChange", "OnCanvasGroupAlphaChanged",
            "OnTransformParentChanged", "OnTransformChildrenChanged",
            "OnServerInitialized", "OnPlayerConnected", "OnPlayerDisconnected", "OnFailedToConnect",
            "OnFailedToConnectToMasterServer", "OnMasterServerEvent", "OnNetworkInstantiate", "OnSerializeNetworkView",
            "OnPostProcessVolume", "OnLevelWasLoaded"
        };

        private static readonly HashSet<string> UnityBaseTypeNames = new HashSet<string>(StringComparer.Ordinal)
        {
            "UnityEngine.MonoBehaviour", "UnityEngine.ScriptableObject", "UnityEngine.Component",
            "UnityEngine.Behaviour", "BepInEx.BaseUnityPlugin", "BepInEx.BaseUnityBehaviour"
        };

        // True when the type derives (through in-module bases) from a Unity
        // component class whose fields are serialized by name.
        private static bool IsUnitySerializedType(TypeDef t)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            TypeDef cur = t;
            while (cur != null)
            {
                string full = cur.FullName ?? "";
                if (UnityBaseTypeNames.Contains(full)) return true;
                if (!seen.Add(full)) break;
                var bt = cur.BaseType;
                if (bt == null) break;
                var btd = bt as TypeDef;
                if (btd != null) { cur = btd; continue; }
                return UnityBaseTypeNames.Contains(bt.FullName ?? "");
            }
            return false;
        }
        // Harmony discovers patch methods BY NAME (PatchAll scans the patch
        // class for methods called Prefix/Postfix/Transpiler/...), injects
        // arguments BY PARAMETER NAME (__instance, __result, original
        // argument names, ___field for private fields) and resolves patch
        // TARGETS by string name ([HarmonyPatch(typeof(X), "Search")],
        // AccessTools.Method(..., "Search"), GetMethod("Search"),
        // Traverse...Field("x")). Renaming any of those silently breaks the
        // patches: Harmony then throws e.g.
        // "MissingMethodException: void .SceneSet`1.Search()".
        // (Convention names live in ProtectionBase.HarmonyPatchMethodNames,
        // including TargetMethod/TargetMethods used by [HarmonyPatch] classes
        // with no arguments to hand Harmony the original method.)

        private bool harmonyDetected;
        private bool stringRefProtection;
        private readonly HashSet<string> referencedNames = new HashSet<string>(StringComparer.Ordinal);
        private readonly HashSet<string> exactLiterals = new HashSet<string>(StringComparer.Ordinal);
        private readonly HashSet<MethodDef> harmonyPatchMethods = new HashSet<MethodDef>();
        // Methods used as manual Harmony patches (new HarmonyMethod(...),
        // AccessTools.Method(typeof(OwnHooks), "HookPrefix"), nameof(...) at
        // patch call sites). Their names appear as string literals, but their
        // PARAMETERS are matched by Harmony to the original method's
        // arguments by name (_playerName, stream, _info...), so parameter
        // renaming must skip them even though they use no convention name.
        private readonly HashSet<MethodDef> harmonyManualPatchMethods = new HashSet<MethodDef>();
        private readonly HashSet<string> harmonyTargetMethodNames = new HashSet<string>(StringComparer.Ordinal);
        private readonly HashSet<string> harmonyPatchParamNames = new HashSet<string>(StringComparer.Ordinal);
        private readonly HashSet<string> harmonyFieldNames = new HashSet<string>(StringComparer.Ordinal);
        // Types Harmony pokes by name: declaring types from [HarmonyPatch]
        // attributes (including the empty [HarmonyPatch] + TargetMethod()
        // form, where the type is found by the TargetMethod body). ALL of
        // their members are preserved - Harmony may resolve fields/methods
        // on them through
        // mechanisms that leave no string literal in this assembly (patch
        // ___field injection, MethodType/argument-type based lookup, manual
        // Patch(AccessTools.Method(...)) calls), which is exactly how a
        // renamed 'known' field or patch target surfaces at runtime as
        // MissingField / "Undefined target method for patch method".
        private readonly HashSet<uint> harmonyTargetTypeTokens = new HashSet<uint>();
        private readonly HashSet<TypeDef> harmonyPatchTypes = new HashSet<TypeDef>();

        private bool IsHarmonyTargetType(TypeDef t)
        {
            return t != null && harmonyTargetTypeTokens.Contains(t.MDToken.Raw);
        }

        private readonly Random rnd;
        private readonly string alphabet;
        private readonly string letters;

        public RenamerProtection(Ctx ctx, ObfuscationReport report) : base(ctx, report)
        {
            var ro = ctx.Options.RenameOptions;
            rnd = new Random(ro.Seed ^ ctx.Options.Seed);
            var seen = new HashSet<char>();
            var sb = new StringBuilder();
            foreach (char c in (ro.Alphabet ?? ""))
            {
                if (!char.IsLetterOrDigit(c) && c != '_') continue;
                if (seen.Add(c)) sb.Append(c);
            }
            alphabet = sb.Length > 0 ? sb.ToString() : "Il1O0oS5";
            var ls = new StringBuilder();
            foreach (char c in alphabet) if (char.IsLetter(c) || c == '_') ls.Append(c);
            letters = ls.Length > 0 ? ls.ToString() : "IlOoSs";
        }

        public override void Run()
        {
            var ro = ctx.Options.RenameOptions;
            // Force overrides both the public-API safety switch and the
            // reflection restrictions: public names and types are renamed too.
            bool force = ro.Force;
            bool keepPublic = force ? false : (ctx.Options.Safety.KeepPublicApi || !ro.RenamePublicMembers);
            bool reflectionMode = ctx.Options.Safety.UsesReflection;
            bool reflectionStrict = reflectionMode && !force;
            bool serializationMode = ctx.Options.Safety.UsesSerialization;
            bool xamlMode = ctx.Options.Safety.UsesWpfXaml;

            var types = EnumerateTypes(ctx.Module).ToList();

            // Harmony / by-string-name surface is collected from the original
            // bodies by the pipeline before other protections rewrite them;
            // fall back to collecting here when used standalone.
            if (ctx.HarmonyPrecollect != null && !object.ReferenceEquals(ctx.HarmonyPrecollect, this))
                AdoptHarmonyInfo(ctx.HarmonyPrecollect);
            else
                CollectHarmonyInfo(types);
            stringRefProtection = harmonyDetected || reflectionStrict;
            if (harmonyDetected)
                ctx.Warn("Обнаружен Harmony: методы-патчи (Prefix/Postfix/Transpiler и т.д.), члены типов-целей патчей, члены патч-классов и имена из строковых ссылок не переименовываются - Harmony ищет их по имени, иначе патчи ломаются (MissingMethod/MissingField/Undefined target).");

            // ----- Namespaces (own pass; each namespace gets its own new name) -----
            if (ro.RenameNamespaces && !reflectionStrict)
            {
                var usedNs = new HashSet<string>(StringComparer.Ordinal);
                foreach (var t in types)
                {
                    string ns = t.Namespace.ToString();
                    if (!string.IsNullOrEmpty(ns)) usedNs.Add(ns);
                }
                var nsMap = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (var t in types)
                {
                    if (ctx.GeneratedTypes.Contains(t) || t.IsGlobalModuleType) continue;
                    string ns = t.Namespace.ToString();
                    if (string.IsNullOrEmpty(ns)) continue;
                    if (stringRefProtection && IsReferencedDotted(ns)) continue; // referenced by string name (Type.GetType("Ns.Type"), ...)
                    string nn;
                    if (!nsMap.TryGetValue(ns, out nn))
                    {
                        nn = GenName(usedNs);
                        usedNs.Add(nn);
                        nsMap[ns] = nn;
                        report.RenamedNamespaces++;
                    }
                    t.Namespace = nn;
                }
            }

            // ----- Types -----
            if (ro.RenameTypes && !reflectionStrict)
            {
                var usedSimple = new HashSet<string>(StringComparer.Ordinal);
                foreach (var t in types) usedSimple.Add(t.Name.ToString());
                foreach (var t in types)
                {
                    if (!CanRenameType(t, keepPublic, serializationMode, xamlMode)) continue;
                    string nn = GenName(usedSimple);
                    t.Name = nn;
                    report.RenamedTypes++;
                }
            }

            // ----- Property / event rename plans (accessors follow) -----
            var propNewName = new Dictionary<PropertyDef, string>();
            var propUsedByType = new Dictionary<TypeDef, HashSet<string>>();
            var eventNewName = new Dictionary<EventDef, string>();
            var eventUsedByType = new Dictionary<TypeDef, HashSet<string>>();

            if (ro.RenameProperties || ro.RenameEvents)
            {
                foreach (var t in types)
                {
                    if (ctx.GeneratedTypes.Contains(t)) continue;
                    if (IsHarmonyTargetType(t) || harmonyPatchTypes.Contains(t)) continue; // Harmony resolves members of target/patch types by name
                    if (ro.RenameProperties)
                    {
                        var used = UsedSet(propUsedByType, t, t.Properties.Select(x => x.Name.ToString()));
                        foreach (var p in t.Properties)
                        {
                            if (p.Name.ToString().Contains("<")) continue;
                            if (keepPublic && IsPublic(p)) continue;
                            if (reflectionStrict && !IsPrivate(p)) continue;
                            string pname = p.Name.ToString();
                            if (harmonyFieldNames.Contains(pname)) continue; // accessed from a patch via ___name
                            if (stringRefProtection && (referencedNames.Contains(pname) || referencedNames.Contains("get_" + pname) || referencedNames.Contains("set_" + pname))) continue;
                            string nn = GenName(used);
                            propNewName[p] = nn;
                            string old = p.Name.ToString();
                            p.Name = nn;
                            report.RenamedProperties++;
                            // sync accessor names so get_X/set_X stay consistent
                            if (p.GetMethod != null && p.GetMethod.Name.ToString() == "get_" + old)
                                p.GetMethod.Name = "get_" + nn;
                            if (p.SetMethod != null && p.SetMethod.Name.ToString() == "set_" + old)
                                p.SetMethod.Name = "set_" + nn;
                        }
                    }
                    if (ro.RenameEvents)
                    {
                        var used = UsedSet(eventUsedByType, t, t.Events.Select(x => x.Name.ToString()));
                        foreach (var e in t.Events)
                        {
                            if (e.Name.ToString().Contains("<")) continue;
                            if (keepPublic && IsPublic(e)) continue;
                            if (reflectionStrict && !IsPrivate(e)) continue;
                            string ename = e.Name.ToString();
                            if (harmonyFieldNames.Contains(ename)) continue; // accessed from a patch via ___name
                            if (stringRefProtection && (referencedNames.Contains(ename) || referencedNames.Contains("add_" + ename) || referencedNames.Contains("remove_" + ename) || referencedNames.Contains("raise_" + ename))) continue;
                            string nn = GenName(used);
                            eventNewName[e] = nn;
                            string old = e.Name.ToString();
                            e.Name = nn;
                            report.RenamedEvents++;
                            if (e.AddMethod != null && e.AddMethod.Name.ToString() == "add_" + old)
                                e.AddMethod.Name = "add_" + nn;
                            if (e.RemoveMethod != null && e.RemoveMethod.Name.ToString() == "remove_" + old)
                                e.RemoveMethod.Name = "remove_" + nn;
                        }
                    }
                }
            }

            // ----- Methods -----
            if (ro.RenameMethods)
            {
                // group key -> new name (shared by overrides/interface impls)
                var groups = new Dictionary<string, string>(StringComparer.Ordinal);
                // pre-seed used names per declaring type
                var usedByType = new Dictionary<TypeDef, HashSet<string>>();
                foreach (var t in types)
                {
                    var used = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var m in t.Methods) used.Add(m.Name.ToString());
                    usedByType[t] = used;
                }

                foreach (var t in types)
                {
                    if (ctx.GeneratedTypes.Contains(t)) continue;
                    foreach (var m in t.Methods)
                    {
                        if (!CanRenameMethod(m, keepPublic, reflectionStrict)) continue;
                        if (IsAccessorOfRenamed(m, propNewName, eventNewName)) continue; // already synced

                        string key = GroupKey(m);
                        string nn;
                        if (!groups.TryGetValue(key, out nn))
                        {
                            nn = GenName(usedByType[t]);
                            groups[key] = nn;
                        }
                        else
                        {
                            // ensure uniqueness inside this declaring type too
                            var used = usedByType[t];
                            if (used.Contains(nn))
                            {
                                nn = GenName(used);
                            }
                        }
                        m.Name = nn;
                        usedByType[t].Add(nn);
                        report.RenamedMethods++;
                    }
                }
            }

            // ----- Fields -----
            if (ro.RenameFields)
            {
                foreach (var t in types)
                {
                    if (ctx.GeneratedTypes.Contains(t)) continue;
                    if (t.IsEnum) continue;
                    if (IsUnitySerializedType(t)) continue; // Unity serializes fields by name
                    if (IsHarmonyTargetType(t) || harmonyPatchTypes.Contains(t)) continue; // Harmony/Traverse may read fields by name
                    var used = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var f in t.Fields) used.Add(f.Name.ToString());
                    bool typeSerializable = HasAttr(t.CustomAttributes, "SerializableAttribute");
                    foreach (var f in t.Fields)
                    {
                        if (ctx.GeneratedFields.Contains(f)) continue;
                        string n = f.Name.ToString();
                        if (n.Contains("<")) continue; // compiler backing fields etc.
                        if (keepPublic && f.IsPublic) continue;
                        if (reflectionStrict && !f.IsPrivate) continue;
                        if (serializationMode && typeSerializable) continue;
                        if (f.IsLiteral && f.IsPublic) continue;
                        if (HasAttr(f.CustomAttributes, "SerializeField")) continue;
                        if (harmonyFieldNames.Contains(n)) continue; // accessed from a patch via ___fieldName
                        if (stringRefProtection && referencedNames.Contains(n)) continue; // Traverse/GetField("name") etc.
                        string nn = GenName(used);
                        f.Name = nn;
                        used.Add(nn);
                        report.RenamedFields++;
                    }
                }
            }

            // ----- Parameters -----
            if (ro.RenameParameters)
            {
                foreach (var t in types)
                {
                    if (ctx.GeneratedTypes.Contains(t)) continue;
                    foreach (var m in t.Methods)
                    {
                        if (ctx.GeneratedMethods.Contains(m)) continue;
                        if (m.Name.ToString().Contains("<")) continue;
                        if (harmonyDetected && (IsHarmonyTargetType(t) || harmonyPatchTypes.Contains(t))) continue; // patch/target types: Harmony matches parameters by name
                        if (harmonyDetected && harmonyPatchMethods.Contains(m)) continue; // Harmony injects by parameter name
                        if (harmonyDetected && harmonyManualPatchMethods.Contains(m)) continue; // manual patch: params matched to original by name
                        if (harmonyDetected && harmonyTargetMethodNames.Contains(m.Name.ToString())) continue; // patch params match originals by name
                        var used = new HashSet<string>(StringComparer.Ordinal);
                        foreach (var p in m.Parameters) used.Add(p.Name.ToString());
                        for (int i = 0; i < m.Parameters.Count; i++)
                        {
                            var p = m.Parameters[i];
                            if (i == 0 && m.MethodSig.HasThis) continue;
                            if (string.IsNullOrEmpty(p.Name.ToString())) continue;
                            string pn = p.Name.ToString();
                            if (harmonyDetected && pn.StartsWith("__")) continue; // __instance/__result/___field injection names
                            if (harmonyDetected && harmonyPatchParamNames.Contains(pn)) continue; // matches a patch parameter name
                            string nn = GenName(used); // full configured length, like every other category
                            p.Name = nn;
                            used.Add(nn);
                            report.RenamedParameters++;
                        }
                    }
                }
            }

            // ----- Locals (local variables of every type: bool, string, any) -----
            if (ro.RenameLocals)
            {
                foreach (var t in types)
                {
                    if (ctx.GeneratedTypes.Contains(t)) continue;
                    foreach (var m in t.Methods)
                    {
                        if (ctx.GeneratedMethods.Contains(m)) continue;
                        var body = m.Body;
                        if (body == null || body.Variables.Count == 0) continue;
                        var used = new HashSet<string>(StringComparer.Ordinal);
                        foreach (var v in body.Variables)
                            if (!string.IsNullOrEmpty(v.Name)) used.Add(v.Name);
                        foreach (var v in body.Variables)
                        {
                            if (string.IsNullOrEmpty(v.Name)) continue;
                            string nn = GenName(used);
                            v.Name = nn;
                            used.Add(nn);
                            report.RenamedLocals++;
                        }
                    }
                }
            }
        }

        private bool IsReferenced(string name)
        {
            return !string.IsNullOrEmpty(name) && (referencedNames.Contains(name) || exactLiterals.Contains(name));
        }

        private bool IsReferencedDotted(string name)
        {
            if (IsReferenced(name)) return true;
            foreach (var part in name.Split('.'))
                if (referencedNames.Contains(part)) return true;
            return false;
        }

        private static string NormalizeTypeKey(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            s = s.Trim();
            int comma = s.IndexOf(',');
            if (comma >= 0) s = s.Substring(0, comma).Trim();
            int lt = s.IndexOf('<');
            if (lt >= 0) s = s.Substring(0, lt);
            var sb = new StringBuilder();
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '`')
                {
                    while (i + 1 < s.Length && char.IsDigit(s[i + 1])) i++;
                    continue;
                }
                sb.Append(c);
            }
            return sb.ToString().Trim();
        }

        private static string SimpleTypeKey(string normalized)
        {
            int i = Math.Max(normalized.LastIndexOf('.'), Math.Max(normalized.LastIndexOf('/'), normalized.LastIndexOf('+')));
            return i >= 0 ? normalized.Substring(i + 1) : normalized;
        }

        private static bool HasHarmonyAttr(IEnumerable<CustomAttribute> attrs)
        {
            if (attrs == null) return false;
            foreach (var ca in attrs)
                if (ca.TypeFullName.IndexOf("Harmony", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        /// <summary>
        /// Collects everything Harmony (or other by-name reflection code in
        /// this assembly) resolves BY STRING NAME, before any renaming:
        ///  - every string literal (ldstr) and every string attribute argument,
        ///    tokenised into identifier pieces ("Ns.Type.Method()" protects
        ///    Type and Method as well);
        ///  - method names from [HarmonyPatch] attributes;
        ///  - patch methods (Harmony-annotated, or conventional names such as
        ///    Prefix/Postfix in a Harmony assembly);
        ///  - parameter names used by patch methods (Harmony injects original
        ///    arguments and ___privateField by name).
        /// </summary>
        private void AdoptHarmonyInfo(RenamerProtection other)
        {
            harmonyDetected = other.harmonyDetected;
            referencedNames.UnionWith(other.referencedNames);
            exactLiterals.UnionWith(other.exactLiterals);
            harmonyPatchMethods.UnionWith(other.harmonyPatchMethods);
            harmonyManualPatchMethods.UnionWith(other.harmonyManualPatchMethods);
            harmonyTargetMethodNames.UnionWith(other.harmonyTargetMethodNames);
            harmonyPatchParamNames.UnionWith(other.harmonyPatchParamNames);
            harmonyFieldNames.UnionWith(other.harmonyFieldNames);
            harmonyTargetTypeTokens.UnionWith(other.harmonyTargetTypeTokens);
            harmonyPatchTypes.UnionWith(other.harmonyPatchTypes);
        }

        public void CollectHarmonyInfo(List<TypeDef> types)
        {
            if (ctx.Options != null && ctx.Options.Safety != null && ctx.Options.Safety.UsesHarmony)
                harmonyDetected = true;
            try
            {
                foreach (var r in ctx.Module.GetAssemblyRefs())
                {
                    string rn = r.Name.ToString();
                    if (rn.IndexOf("Harmony", StringComparison.OrdinalIgnoreCase) >= 0)
                        harmonyDetected = true;
                }
            }
            catch { }

            void AddLiteral(string s)
            {
                if (string.IsNullOrEmpty(s)) return;
                exactLiterals.Add(s);
                referencedNames.Add(s);
                // Tokenise into identifier pieces so qualified names protect
                // their parts too ("SampleLib.SceneSet`1.Search()" -> Search).
                var sb = new StringBuilder();
                foreach (char c in s)
                {
                    if (char.IsLetterOrDigit(c) || c == '_') sb.Append(c);
                    else
                    {
                        if (sb.Length > 0) { referencedNames.Add(sb.ToString()); sb.Clear(); }
                    }
                }
                if (sb.Length > 0) referencedNames.Add(sb.ToString());
            }

            void ScanValue(object v)
            {
                if (v == null) return;
                var str = v as string;
                if (str != null) { AddLiteral(str); return; }
                if (v is CAArgument) { ScanValue(((CAArgument)v).Value); return; }
                var en = v as System.Collections.IEnumerable;
                if (en != null)
                {
                    foreach (object item in en)
                        ScanValue(item);
                }
            }

            TypeDef ResolveTypeSigToTypeDef(TypeSig sig)
            {
                try
                {
                    var gis = sig as GenericInstSig;
                    if (gis != null) return ResolveTypeSigToTypeDef(gis.GenericType);
                    var cs = sig as ClassSig;
                    if (cs != null && cs.TypeRef != null)
                    {
                        var rtd = cs.TypeRef.ResolveTypeDef();
                        if (rtd != null && rtd.Module == ctx.Module) return rtd;
                    }
                }
                catch { }
                return null;
            }

            TypeDef MatchTypeByName(string typeString)
            {
                if (string.IsNullOrEmpty(typeString)) return null;
                string want = NormalizeTypeKey(typeString);
                string wantSimple = SimpleTypeKey(want);
                foreach (var t in types)
                {
                    string full = NormalizeTypeKey(t.FullName ?? "");
                    if (full == want || SimpleTypeKey(full) == wantSimple) return t;
                }
                return null;
            }

            void AddUnderscoreFieldNames(string pn)
            {
                if (string.IsNullOrEmpty(pn) || !pn.StartsWith("__")) return;
                if (pn.Length > 3) harmonyFieldNames.Add(pn.Substring(3));
                string trimmed = pn.TrimStart('_');
                if (trimmed.Length > 0) harmonyFieldNames.Add(trimmed);
            }

            void ScanAttrs(IEnumerable<CustomAttribute> attrs)
            {
                if (attrs == null) return;
                foreach (var ca in attrs)
                {
                    string full = ca.TypeFullName ?? "";
                    if (full.IndexOf("Harmony", StringComparison.OrdinalIgnoreCase) >= 0)
                        harmonyDetected = true;
                    // [HarmonyPatch(typeof(X), "Search")] / ( "Ns.X", "Search" ) / (..., MethodType):
                    // the method name is the last string constructor argument, the
                    // declaring type is the first Type argument (or first string
                    // in the string-type form). Remember the whole target type:
                    // Harmony may resolve ANY of its members by name (including
                    // fields like SceneSet.known that leave no string literal).
                    if (full.EndsWith("HarmonyPatchAttribute", StringComparison.Ordinal))
                    {
                        string lastString = null;
                        string firstString = null;
                        TypeDef targetTd = null;
                        foreach (var arg in ca.ConstructorArguments)
                        {
                            var sv = arg.Value as string;
                            if (sv != null)
                            {
                                if (firstString == null) firstString = sv;
                                lastString = sv;
                            }
                            var ts = arg.Value as TypeSig;
                            if (ts != null && targetTd == null)
                                targetTd = ResolveTypeSigToTypeDef(ts);
                        }
                        if (!string.IsNullOrEmpty(lastString))
                            harmonyTargetMethodNames.Add(lastString);
                        if (targetTd == null)
                            targetTd = MatchTypeByName(firstString);
                        if (targetTd != null)
                            harmonyTargetTypeTokens.Add(targetTd.MDToken.Raw);
                    }
                    foreach (var arg in ca.ConstructorArguments)
                        ScanValue(arg.Value);
                    foreach (var na in ca.NamedArguments)
                        ScanValue(na.Argument.Value);
                }
            }

            try { ScanAttrs(ctx.Module.CustomAttributes); } catch { }
            try { if (ctx.Module.Assembly != null) ScanAttrs(ctx.Module.Assembly.CustomAttributes); } catch { }

            foreach (var t in types)
            {
                ScanAttrs(t.CustomAttributes);
                foreach (var m in t.Methods)
                {
                    ScanAttrs(m.CustomAttributes);
                    var body = m.Body;
                    if (body != null)
                    {
                        foreach (var instr in body.Instructions)
                        {
                            var ls = instr.Operand as string;
                            if (ls != null) AddLiteral(ls);
                        }
                        // NOTE: types passed via typeof(...) to HarmonyLib calls
                        // are deliberately NOT blanket-preserved here. In real
                        // mods that is usually the plugin's own host class
                        // (typeof(MainController) in AccessTools.Method(...,
                        // nameof(PatchMethod))) - preserving every member of
                        // it would gut renaming of the whole class, while its
                        // by-name surface is already covered precisely: patch
                        // method names come from literals and manual patch
                        // methods (below) keep their parameter names.
                    }
                }
                foreach (var f in t.Fields) ScanAttrs(f.CustomAttributes);
                foreach (var p in t.Properties) ScanAttrs(p.CustomAttributes);
                foreach (var e in t.Events) ScanAttrs(e.CustomAttributes);
            }

            // Patch methods + ___field parameter references.
            foreach (var t in types)
            {
                bool typeHasHarmony = HasHarmonyAttr(t.CustomAttributes);
                bool anyPatchInType = typeHasHarmony;
                foreach (var m in t.Methods)
                {
                    string mn = m.Name.ToString();
                    bool hasHarmony = HasHarmonyAttr(m.CustomAttributes);
                    if (hasHarmony || (harmonyDetected && HarmonyPatchMethodNames.Contains(mn)))
                    {
                        harmonyPatchMethods.Add(m);
                        anyPatchInType = true;
                    }
                    // Manual patch methods: referenced by string name from
                    // patch-installation code (GetMethod("..."), AccessTools.
                    // Method(typeof(Own), nameof(...)), HarmonyMethod(typeof(Own), "name")).
                    // Their parameter names (_playerName, stream, _info) are
                    // matched by Harmony against the ORIGINAL method's
                    // arguments, so they must not be renamed.
                    if (harmonyDetected && referencedNames.Contains(mn))
                    {
                        harmonyManualPatchMethods.Add(m);
                        foreach (var p in m.Parameters)
                        {
                            string pn = p.Name.ToString();
                            if (!pn.StartsWith("__") && !string.IsNullOrEmpty(pn))
                                harmonyPatchParamNames.Add(pn);
                        }
                    }
                    if (harmonyDetected)
                    {
                        foreach (var p in m.Parameters)
                            AddUnderscoreFieldNames(p.Name.ToString());
                    }
                    if (hasHarmony || typeHasHarmony || harmonyPatchMethods.Contains(m))
                    {
                        foreach (var p in m.Parameters)
                        {
                            string pn = p.Name.ToString();
                            AddUnderscoreFieldNames(pn);
                            if (!pn.StartsWith("__") && !string.IsNullOrEmpty(pn))
                                harmonyPatchParamNames.Add(pn);
                        }
                    }
                }
                if (anyPatchInType)
                    harmonyPatchTypes.Add(t);
            }

            // Nested types of target/patch types belong to the same by-name
            // surface (e.g. a private holder class nested in a patch target).
            bool changed = true;
            while (changed)
            {
                changed = false;
                foreach (var t in types)
                {
                    var dt = t.DeclaringType;
                    while (dt != null)
                    {
                        if (harmonyTargetTypeTokens.Contains(dt.MDToken.Raw) && !harmonyTargetTypeTokens.Contains(t.MDToken.Raw))
                        {
                            harmonyTargetTypeTokens.Add(t.MDToken.Raw);
                            changed = true;
                            break;
                        }
                        if (harmonyPatchTypes.Contains(dt) && !harmonyPatchTypes.Contains(t))
                        {
                            harmonyPatchTypes.Add(t);
                            changed = true;
                            break;
                        }
                        dt = dt.DeclaringType;
                    }
                }
            }
        }

        private bool CanRenameType(TypeDef t, bool keepPublic, bool serializationMode, bool xamlMode)
        {
            if (ctx.GeneratedTypes.Contains(t)) return false;
            if (t.IsGlobalModuleType) return false;
            string n = t.Name.ToString();
            if (n.Contains("<") || string.IsNullOrEmpty(n)) return false;
            if (keepPublic && t.IsPublic) return false;
            if (serializationMode && HasAttr(t.CustomAttributes, "SerializableAttribute")) return false;
            if (HasAttr(t.CustomAttributes, "ComImportAttribute")) return false;
            if (xamlMode && IsXamlType(t)) return false;
            if (stringRefProtection && (referencedNames.Contains(n) || exactLiterals.Contains(t.FullName ?? ""))) return false; // looked up by string name
            return true;
        }

        private bool CanRenameMethod(MethodDef m, bool keepPublic, bool reflectionStrict)
        {
            if (ctx.GeneratedMethods.Contains(m) || ctx.SkipMethods.Contains(m)) return false;
            string n = m.Name.ToString();
            if (string.IsNullOrEmpty(n) || n.Contains("<") || n.Contains(".")) return false;
            if (n == ".ctor" || n == ".cctor") return false;
            if (UnityMagicMethods.Contains(n)) return false; // Unity calls these by name
            if (harmonyPatchMethods.Contains(m)) return false; // Harmony finds patch methods by name
            if (IsHarmonyTargetType(m.DeclaringType) || harmonyPatchTypes.Contains(m.DeclaringType)) return false; // members of patch targets / patch classes stay
            if (harmonyDetected && harmonyTargetMethodNames.Contains(n)) return false; // [HarmonyPatch(..., "name")] targets
            if (stringRefProtection && referencedNames.Contains(n)) return false; // GetMethod("name")/AccessTools/Traverse/nameof(...)
            if (n.StartsWith("op_", StringComparison.Ordinal)) return false;
            if (ctx.Module.ManagedEntryPoint == m) return false;
            if (m.DeclaringType != null && ctx.GeneratedTypes.Contains(m.DeclaringType)) return false;
            if (keepPublic && m.IsPublic) return false;
            if (reflectionStrict && !m.IsPrivate) return false;
            return true;
        }

        private static bool IsAccessorOfRenamed(MethodDef m, Dictionary<PropertyDef, string> props, Dictionary<EventDef, string> events)
        {
            if (m.DeclaringType == null) return false;
            foreach (var p in m.DeclaringType.Properties)
            {
                if (!props.ContainsKey(p)) continue;
                if (p.GetMethod == m || p.SetMethod == m) return true;
            }
            foreach (var e in m.DeclaringType.Events)
            {
                if (!events.ContainsKey(e)) continue;
                if (e.AddMethod == m || e.RemoveMethod == m || e.InvokeMethod == m) return true;
            }
            return false;
        }

        private static string GroupKey(MethodDef m)
        {
            var sb = new StringBuilder();
            sb.Append(m.Name.ToString());
            sb.Append('(');
            if (m.MethodSig != null)
            {
                foreach (var p in m.MethodSig.Params)
                {
                    sb.Append(p.FullName);
                    sb.Append(',');
                }
                sb.Append(")->");
                sb.Append(m.MethodSig.RetType != null ? m.MethodSig.RetType.FullName : "");
            }
            return sb.ToString();
        }

        private string GenName(HashSet<string> used)
        {
            return GenName(used, ctx.Options.RenameOptions.Length);
        }

        private string GenName(HashSet<string> used, int length)
        {
            length = Math.Max(1, Math.Min(RenameOptions.MaxLength, length));
            for (int attempt = 0; attempt < 200; attempt++)
            {
                var sb = new StringBuilder(length);
                sb.Append(letters[rnd.Next(letters.Length)]);
                for (int i = 1; i < length; i++)
                    sb.Append(alphabet[rnd.Next(alphabet.Length)]);
                string s = sb.ToString();
                if (used.Add(s)) return s;
            }
            // Fallback (name collisions): mutate the tail counter-style so
            // the result keeps EXACTLY the requested length.
            if (alphabet.Length == 1)
            {
                string baseName = GenRaw(length);
                for (int suffix = 0; ; suffix++)
                {
                    string s = baseName + suffix.ToString();
                    if (used.Add(s)) return s;
                }
            }
            for (int suffix = 0; ; suffix++)
            {
                char[] chars = GenRaw(length).ToCharArray();
                int n = suffix;
                for (int pos = length - 1; pos >= 0 && n > 0; pos--)
                {
                    int idx = alphabet.IndexOf(chars[pos]);
                    if (idx < 0) idx = 0;
                    int ni = idx + (n % alphabet.Length);
                    n /= alphabet.Length;
                    if (ni >= alphabet.Length) { ni -= alphabet.Length; n++; }
                    chars[pos] = alphabet[ni];
                }
                string s = new string(chars);
                if (used.Add(s)) return s;
            }
        }

        private string GenRaw(int length)
        {
            var sb = new StringBuilder(length);
            sb.Append(letters[rnd.Next(letters.Length)]);
            for (int i = 1; i < length; i++)
                sb.Append(alphabet[rnd.Next(alphabet.Length)]);
            return sb.ToString();
        }

        private static HashSet<string> UsedSet(Dictionary<TypeDef, HashSet<string>> map, TypeDef t, IEnumerable<string> existing)
        {
            HashSet<string> used;
            if (!map.TryGetValue(t, out used))
            {
                used = new HashSet<string>(existing, StringComparer.Ordinal);
                map[t] = used;
            }
            return used;
        }

        private static bool IsPublic(PropertyDef p) { return p.GetMethod != null ? p.GetMethod.IsPublic : (p.SetMethod != null && p.SetMethod.IsPublic); }
        private static bool IsPrivate(PropertyDef p) { return p.GetMethod != null ? p.GetMethod.IsPrivate : (p.SetMethod != null && p.SetMethod.IsPrivate); }
        private static bool IsPublic(EventDef e) { return e.AddMethod != null && e.AddMethod.IsPublic; }
        private static bool IsPrivate(EventDef e) { return e.AddMethod != null && e.AddMethod.IsPrivate; }

        private static bool HasAttr(IEnumerable<CustomAttribute> provider, string suffix)
        {
            foreach (var ca in provider)
                if (ca.TypeFullName.EndsWith(suffix, StringComparison.Ordinal)) return true;
            return false;
        }

        private static bool IsXamlType(TypeDef t)
        {
            if (t.BaseType != null)
            {
                string f = t.BaseType.FullName;
                if (f.StartsWith("System.Windows")) return true;
            }
            foreach (var ca in t.CustomAttributes)
            {
                if (ca.TypeFullName.Contains("Xaml")) return true;
            }
            return false;
        }
    }
}
