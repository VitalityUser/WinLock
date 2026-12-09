using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using WinLock.Core.Models;

namespace WinLock.App.Views;

public partial class AppRuleEditorWindow : Window
{
    public AppGuardAction SelectedGuardAction { get; private set; }
    public int UnlockGraceMinutes { get; private set; }
    public bool RelockOnExit { get; private set; }
    public bool ScheduleEnabled { get; private set; }
    public string ScheduleStartTime { get; private set; } = "09:00";
    public string ScheduleEndTime { get; private set; } = "17:00";
    public int ScheduleDaysMask { get; private set; } = AppScheduleEvaluator.AllDaysMask;
    public string WindowTitleKeywords { get; private set; } = string.Empty;

    public AppRuleEditorWindow(
        InstalledAppInfo app,
        LockedAppRule? existingRule,
        ImageSource? icon)
    {
        InitializeComponent();

        ArgumentNullException.ThrowIfNull(app);

        AppTitleText.Text = app.DisplayName;
        AppSubText.Text = string.IsNullOrWhiteSpace(app.ExecutablePath) ? app.ExecutableName : app.ExecutablePath;
        MonogramText.Text = string.IsNullOrWhiteSpace(app.DisplayName) ? "A" : app.DisplayName.Trim()[0].ToString().ToUpperInvariant();
        if (icon is not null)
        {
            AppIconImage.Source = icon;
            MonogramText.Visibility = Visibility.Collapsed;
        }

        AppGuardAction action = existingRule?.GuardAction ?? AppGuardAction.MinimizeAndPrompt;
        GuardActionCombo.SelectedIndex = action == AppGuardAction.TerminateAndPrompt ? 1 : 0;

        GraceMinutesBox.Text = (existingRule?.UnlockGraceMinutes ?? 0).ToString();
        RelockOnExitCheck.IsChecked = existingRule?.RelockOnExit ?? true;
        WindowTitleKeywordsBox.Text = existingRule?.WindowTitleKeywords ?? string.Empty;

        bool schedEnabled = existingRule?.ScheduleEnabled ?? false;
        ScheduleEnabledCheck.IsChecked = schedEnabled;
        StartTimeBox.Text = existingRule?.ScheduleStartTime ?? "09:00";
        EndTimeBox.Text = existingRule?.ScheduleEndTime ?? "17:00";

        int mask = existingRule?.ScheduleDaysMask ?? AppScheduleEvaluator.AllDaysMask;
        DaySunBtn.IsChecked = AppScheduleEvaluator.IsDaySelected(mask, DayOfWeek.Sunday);
        DayMonBtn.IsChecked = AppScheduleEvaluator.IsDaySelected(mask, DayOfWeek.Monday);
        DayTueBtn.IsChecked = AppScheduleEvaluator.IsDaySelected(mask, DayOfWeek.Tuesday);
        DayWedBtn.IsChecked = AppScheduleEvaluator.IsDaySelected(mask, DayOfWeek.Wednesday);
        DayThuBtn.IsChecked = AppScheduleEvaluator.IsDaySelected(mask, DayOfWeek.Thursday);
        DayFriBtn.IsChecked = AppScheduleEvaluator.IsDaySelected(mask, DayOfWeek.Friday);
        DaySatBtn.IsChecked = AppScheduleEvaluator.IsDaySelected(mask, DayOfWeek.Saturday);

        UpdateScheduleEnabledVisual();
    }

    private void ScheduleCheck_Changed(object sender, RoutedEventArgs e)
    {
        UpdateScheduleEnabledVisual();
    }

    private void UpdateScheduleEnabledVisual()
    {
        if (ScheduleFieldsPanel is null)
        {
            return;
        }

        bool enabled = ScheduleEnabledCheck.IsChecked == true;
        ScheduleFieldsPanel.IsEnabled = enabled;
        ScheduleFieldsPanel.Opacity = enabled ? 1.0 : 0.48;
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(GraceMinutesBox.Text.Trim(), out int grace) || grace < 0 || grace > 1440)
        {
            ShowError("Unlock grace period must be between 0 and 1440 minutes.");
            return;
        }

        bool schedEnabled = ScheduleEnabledCheck.IsChecked == true;
        string start = StartTimeBox.Text.Trim();
        string end = EndTimeBox.Text.Trim();
        int mask = BuildDaysMask();

        if (schedEnabled)
        {
            if (!AppScheduleEvaluator.TryParseTime(start, out _) ||
                !AppScheduleEvaluator.TryParseTime(end, out _))
            {
                ShowError("Start and End times must use 24-hour HH:mm format (for example 09:00 and 17:30).");
                return;
            }

            if (mask == 0)
            {
                ShowError("Select at least one day of the week for the lock schedule.");
                return;
            }
        }

        string? actionTag = (GuardActionCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString();
        SelectedGuardAction = string.Equals(actionTag, "TerminateAndPrompt", StringComparison.Ordinal)
            ? AppGuardAction.TerminateAndPrompt
            : AppGuardAction.MinimizeAndPrompt;

        UnlockGraceMinutes = grace;
        RelockOnExit = RelockOnExitCheck.IsChecked == true;
        ScheduleEnabled = schedEnabled;
        ScheduleStartTime = start;
        ScheduleEndTime = end;
        ScheduleDaysMask = mask;
        WindowTitleKeywords = WindowTitleKeywordsBox.Text.Trim();

        DialogResult = true;
        Close();
    }

    private int BuildDaysMask()
    {
        int mask = 0;
        mask = AppScheduleEvaluator.ToggleDay(mask, DayOfWeek.Sunday, DaySunBtn.IsChecked == true);
        mask = AppScheduleEvaluator.ToggleDay(mask, DayOfWeek.Monday, DayMonBtn.IsChecked == true);
        mask = AppScheduleEvaluator.ToggleDay(mask, DayOfWeek.Tuesday, DayTueBtn.IsChecked == true);
        mask = AppScheduleEvaluator.ToggleDay(mask, DayOfWeek.Wednesday, DayWedBtn.IsChecked == true);
        mask = AppScheduleEvaluator.ToggleDay(mask, DayOfWeek.Thursday, DayThuBtn.IsChecked == true);
        mask = AppScheduleEvaluator.ToggleDay(mask, DayOfWeek.Friday, DayFriBtn.IsChecked == true);
        mask = AppScheduleEvaluator.ToggleDay(mask, DayOfWeek.Saturday, DaySatBtn.IsChecked == true);
        return mask;
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void ShowError(string msg)
    {
        ErrorText.Text = msg;
        ErrorText.Visibility = Visibility.Visible;
    }
}
