using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using ObfEngine;

namespace Obfchik
{
    public partial class MainWindow : Window
    {
        private AssemblyAnalysis _analysis;
        private string _lastOutputPath;
        private bool _busy;

        public MainWindow()
        {
            InitializeComponent();
        }

        // ---------------- drag & drop ----------------

        private void Window_DragOver(object sender, DragEventArgs e)
        {
            bool ok = e.Data.GetDataPresent(DataFormats.FileDrop);
            e.Effects = ok ? DragDropEffects.Copy : DragDropEffects.None;
            e.Handled = true;
        }

        private void Window_Drop(object sender, DragEventArgs e)
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop))
            {
                var files = e.Data.GetData(DataFormats.FileDrop) as string[];
                var file = files != null && files.Length > 0
                    ? files.FirstOrDefault(f => f.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    : null;
                if (file != null) _ = LoadAndAnalyzeAsync(file);
            }
        }

        // ---------------- browse ----------------

        private void BrowseInput_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "Выберите сборку для обфускации",
                Filter = "Сборки .NET (*.dll;*.exe)|*.dll;*.exe|Все файлы (*.*)|*.*",
            };
            if (dlg.ShowDialog() == true) _ = LoadAndAnalyzeAsync(dlg.FileName);
        }

        private void BrowseOutput_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFolderDialog { Title = "Папка результата" };
            if (dlg.ShowDialog() == true) txtOutput.Text = dlg.FolderName;
        }

        private void AlphabetPreset_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            var item = cmbAlphabetPreset.SelectedItem as ComboBoxItem;
            if (item == null || txtAlphabet == null) return;
            string tag = item.Tag as string;
            if (!string.IsNullOrEmpty(tag)) txtAlphabet.Text = tag;
        }

        private void Length_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
        {
            if (lblLength != null) lblLength.Text = ((int)sldLength.Value).ToString();
        }

        // ---------------- analysis ----------------

        private async Task LoadAndAnalyzeAsync(string path)
        {
            if (_busy) return;
            txtInput.Text = path;
            await AnalyzeAsync();
        }

        private async void Analyze_Click(object sender, RoutedEventArgs e)
        {
            await AnalyzeAsync();
        }

        private async Task AnalyzeAsync()
        {
            string path = txtInput.Text != null ? txtInput.Text.Trim() : "";
            if (string.IsNullOrEmpty(path)) { SetStatus("Сначала укажите файл сборки.", true); return; }
            if (!File.Exists(path)) { SetStatus("Файл не найден: " + path, true); return; }

            SetBusy(true, "Анализ сборки…");
            try
            {
                var analysis = await Task.Run(() => AssemblyInspector.AnalyzeFile(path));
                _analysis = analysis;
                ApplyAnalysis(analysis);

                string info =
                    "Файл: " + Path.GetFileName(path) + "  ·  " + FormatSize(analysis.FileSize) + "\n" +
                    "Сборка: " + (string.IsNullOrEmpty(analysis.AssemblyName) ? "—" : analysis.AssemblyName) +
                    (analysis.IsStrongNamed ? "  ·  strong name" : "") +
                    (analysis.IsExe ? "  ·  исполняемый (точка входа: " + analysis.EntryPoint + ")" : "") + "\n" +
                    "Платформа: " + analysis.DetectedFramework + "\n" +
                    "Типов: " + analysis.TypeCount + "  ·  Методов: " + analysis.MethodCount + "  ·  Полей: " + analysis.FieldCount +
                    "  ·  Ресурсов: " + analysis.ResourceCount + "\n" +
                    "Обнаружено: " + FeatureList(analysis);
                txtFileInfo.Text = info;
                txtWarnings.Text = string.Join("\n", analysis.Warnings.Select(w => "• " + w));
                AppendLog("Анализ: " + analysis.DetectedFramework + ", типов " + analysis.TypeCount + ", методов " + analysis.MethodCount);
                foreach (var w in analysis.Warnings) AppendLog("[!] " + w);
                SetStatus("Анализ завершён. Настройки безопасности обновлены автоматически.", false);

                if (string.IsNullOrWhiteSpace(txtOutput.Text))
                {
                    try { txtOutput.Text = Path.GetDirectoryName(path); } catch { }
                }
            }
            catch (Exception ex)
            {
                txtFileInfo.Text = "Не удалось проанализировать файл.";
                txtWarnings.Text = ex.Message;
                AppendLog("[!] Ошибка анализа: " + ex.Message);
                SetStatus("Ошибка анализа сборки.", true);
            }
            finally
            {
                SetBusy(false, null);
            }
        }

        private void ApplyAnalysis(AssemblyAnalysis a)
        {
            chkSafetyReflection.IsChecked = a.UsesReflection;
            chkSafetySerialization.IsChecked = a.UsesSerialization;
            chkSafetyWpf.IsChecked = a.UsesWpfXaml;
            chkSafetyEmit.IsChecked = a.UsesDynamicEmit;
            chkSafetyLinqExpr.IsChecked = a.UsesLinqExpressions;
            chkSafetyDI.IsChecked = a.UsesDependencyInjection;
            chkSafetyPInvoke.IsChecked = a.UsesPInvoke;
            ProfileBadge.Text = a.UsesReflection || a.UsesSerialization || a.UsesWpfXaml
                ? "Профиль: Безопасный (обнаружены нюансы)"
                : "Профиль: Сбалансированный";
        }

        private static string FeatureList(AssemblyAnalysis a)
        {
            var list = new System.Collections.Generic.List<string>();
            if (a.UsesReflection) list.Add("рефлексия");
            if (a.UsesSerialization) list.Add("сериализация");
            if (a.UsesWpfXaml) list.Add("WPF/XAML");
            if (a.UsesDynamicEmit) list.Add("Reflection.Emit");
            if (a.UsesLinqExpressions) list.Add("LINQ Expressions");
            if (a.UsesDependencyInjection) list.Add("DI");
            if (a.UsesPInvoke) list.Add("P/Invoke");
            if (a.UsesResources) list.Add("ресурсы");
            if (a.UsesUnity) list.Add("Unity/BepInEx-мод");
            if (a.UsesHarmony) list.Add("Harmony-патчи");
            return list.Count == 0 ? "особенностей не обнаружено" : string.Join(", ", list);
        }

        // ---------------- run ----------------

        private async void Run_Click(object sender, RoutedEventArgs e)
        {
            if (_busy) return;
            string path = txtInput.Text != null ? txtInput.Text.Trim() : "";
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                SetStatus("Укажите существующий файл DLL/EXE.", true);
                BrowseInput_Click(sender, e);
                return;
            }

            var options = BuildOptions();
            SetBusy(true, "Обфускация…");
            btnOpenFolder.IsEnabled = false;
            AppendLog("— Обфускация запущена —");

            try
            {
                var report = await Task.Run(() => Obfuscator.Obfuscate(options));
                if (report.Success)
                {
                    _lastOutputPath = report.OutputPath;
                    string summary =
                        "Готово за " + report.ElapsedMs + " мс\n" +
                        "Результат: " + report.OutputPath + " (" + FormatSize(report.OutputSize) + ")\n" +
                        "Переименовано типов/namespace/методов/полей: " + report.RenamedTypes + "/" + report.RenamedNamespaces + "/" + report.RenamedMethods + "/" + report.RenamedFields + "\n" +
                        "Свойств/событий/параметров/локальных: " + report.RenamedProperties + "/" + report.RenamedEvents + "/" + report.RenamedParameters + "/" + report.RenamedLocals + "\n" +
                        "Косвенных вызовов: " + report.IndirectCallSites + " · Мутаций: " + report.MutatedOperations +
                        " · XOR-индексов: " + report.XoredIndices + "\n" +
                        "Виртуализировано методов: " + report.VirtualizedMethods +
                        " · Защищено импортов: " + report.ProtectedImports +
                        (string.IsNullOrEmpty(report.ArchivePath) ? "" : "\nАрхив: " + report.ArchivePath);
                    AppendLog(summary);
                    if (!string.IsNullOrEmpty(report.ArchivePath))
                        AppendLog("Архив OBF1234 создан: " + report.ArchivePath);
                    SetStatus("Обфускация завершена успешно.", false);
                    btnOpenFolder.IsEnabled = true;
                }
                else
                {
                    AppendLog("[x] Ошибка: " + report.Error);
                    SetStatus("Обфускация завершилась с ошибкой. Подробности в журнале.", true);
                }
            }
            catch (Exception ex)
            {
                AppendLog("[x] " + ex);
                SetStatus("Неожиданная ошибка.", true);
            }
            finally
            {
                SetBusy(false, null);
            }
        }

        private ObfuscationOptions BuildOptions()
        {
            var o = new ObfuscationOptions();
            o.InputPath = txtInput.Text.Trim();
            o.OutputDirectory = txtOutput.Text.Trim();
            o.OverwriteInput = chkOverwrite.IsChecked == true;
            if (chkCreateArchive.IsChecked == true)
            {
                o.ArchiveName = "OBF1234";
                o.ArchiveDirectory = !string.IsNullOrWhiteSpace(txtOutput.Text)
                    ? txtOutput.Text.Trim()
                    : Path.GetDirectoryName(o.InputPath);
            }

            o.Rename = chkRename.IsChecked == true;
            o.RenameOptions.Alphabet = string.IsNullOrWhiteSpace(txtAlphabet.Text) ? "Il1O0oS5" : txtAlphabet.Text.Trim();
            o.RenameOptions.Length = (int)sldLength.Value;
            o.RenameOptions.RenameTypes = chkRenameTypes.IsChecked == true;
            o.RenameOptions.RenameMethods = chkRenameMethods.IsChecked == true;
            o.RenameOptions.RenameFields = chkRenameFields.IsChecked == true;
            o.RenameOptions.RenameProperties = chkRenameProps.IsChecked == true;
            o.RenameOptions.RenameParameters = chkRenameParams.IsChecked == true;
            o.RenameOptions.RenamePublicMembers = chkRenamePublic.IsChecked == true;
            o.RenameOptions.RenameNamespaces = chkRenameNs.IsChecked == true;
            o.RenameOptions.RenameEvents = chkRenameEvents.IsChecked == true;
            o.RenameOptions.RenameLocals = chkRenameLocals.IsChecked == true;
            o.RenameOptions.Force = chkForceRename.IsChecked == true;

            o.IndirectCalls = chkIndirect.IsChecked == true;
            o.MutateMath = chkMath.IsChecked == true;
            o.MathMutationLevel = cmbMathLevel.SelectedIndex >= 0 ? cmbMathLevel.SelectedIndex + 1 : 1;
            o.XorIndices = chkXor.IsChecked == true;

            o.Virtualize = chkVirtualize.IsChecked == true;
            o.VirtualizeOptions.Mode = cmbVirtMode.SelectedIndex == 0 ? VirtualizeMode.None
                : cmbVirtMode.SelectedIndex == 2 ? VirtualizeMode.AllSupported
                : VirtualizeMode.KeyMethods;
            o.VirtualizeOptions.MinIlSize = ParseInt(txtMinIl.Text, 40);
            o.VirtualizeOptions.MaxMethods = ParseInt(txtMaxMethods.Text, 64);
            o.VirtualizeOptions.IncludeMask = txtIncludeMask.Text.Trim();
            o.VirtualizeOptions.ExcludeMask = txtExcludeMask.Text.Trim();

            o.ProtectImports = chkImports.IsChecked == true;
            o.EmbedRuntime = chkEmbed.IsChecked == true;
            o.AntiDebug = chkAntiDebug.IsChecked == true;
            o.AntiVm = chkAntiVm.IsChecked == true;
            o.AntiPatch = chkAntiPatch.IsChecked == true;
            o.AntiDebugTick = chkTick.IsChecked == true;
            o.Reaction = cmbReaction.SelectedIndex >= 0 && cmbReaction.SelectedIndex <= 3
                ? (ReactionMode)cmbReaction.SelectedIndex
                : ReactionMode.FailFast;

            o.Safety.KeepPublicApi = chkKeepPublic.IsChecked == true;
            o.Safety.UsesReflection = chkSafetyReflection.IsChecked == true;
            o.Safety.UsesSerialization = chkSafetySerialization.IsChecked == true;
            o.Safety.UsesWpfXaml = chkSafetyWpf.IsChecked == true;
            o.Safety.UsesDynamicEmit = chkSafetyEmit.IsChecked == true;
            o.Safety.UsesLinqExpressions = chkSafetyLinqExpr.IsChecked == true;
            o.Safety.UsesDependencyInjection = chkSafetyDI.IsChecked == true;
            o.Safety.UsesPInvoke = chkSafetyPInvoke.IsChecked == true;

            o.LogCallback = AppendLog;
            return o;
        }

        private void OpenFolder_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                string dir = null;
                if (!string.IsNullOrEmpty(_lastOutputPath)) dir = Path.GetDirectoryName(_lastOutputPath);
                if (string.IsNullOrEmpty(dir) && !string.IsNullOrWhiteSpace(txtOutput.Text)) dir = txtOutput.Text.Trim();
                if (string.IsNullOrEmpty(dir)) dir = Path.GetDirectoryName(txtInput.Text.Trim());
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                    Process.Start(new ProcessStartInfo("explorer.exe", "\"" + dir + "\"") { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                AppendLog("[!] Не удалось открыть папку: " + ex.Message);
            }
        }

        // ---------------- helpers ----------------

        private void AppendLog(string msg)
        {
            if (msg == null) return;
            Action append = () =>
            {
                txtLog.AppendText(msg + Environment.NewLine);
                txtLog.ScrollToEnd();
            };
            if (Dispatcher.CheckAccess()) append(); else Dispatcher.Invoke(append);
        }

        private void SetBusy(bool busy, string status)
        {
            _busy = busy;
            btnRun.IsEnabled = !busy;
            btnAnalyze.IsEnabled = !busy;
            progBusy.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
            if (status != null) SetStatus(status, false);
        }

        private void SetStatus(string text, bool error)
        {
            txtStatus.Text = text;
            txtStatus.Foreground = new System.Windows.Media.SolidColorBrush(
                error ? System.Windows.Media.Color.FromRgb(0xF8, 0x71, 0x71) : System.Windows.Media.Color.FromRgb(0x8B, 0x94, 0x9E));
        }

        private static int ParseInt(string s, int fallback)
        {
            int v;
            return int.TryParse((s ?? "").Trim(), out v) ? v : fallback;
        }

        private static string FormatSize(long bytes)
        {
            if (bytes < 1024) return bytes + " B";
            if (bytes < 1024 * 1024) return (bytes / 1024.0).ToString("F1") + " KB";
            return (bytes / 1024.0 / 1024.0).ToString("F2") + " MB";
        }
    }
}
