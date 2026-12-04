namespace WinLock.Core.Services;

/// <summary>
/// Tracks temporarily unlocked app sessions, enforcing grace timeouts and automatic re-lock on exit.
/// </summary>
public sealed class AppSessionTracker
{
    private sealed class UnlockSession
    {
        public DateTimeOffset? ExpiresUtc { get; set; }
        public bool RelockOnExit { get; set; }
        public bool HasObservedProcess { get; set; }
        public HashSet<int> AuthorizedPids { get; } = new();
    }

    private readonly IClock _clock;
    private readonly Dictionary<string, UnlockSession> _sessions = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _sync = new();

    public AppSessionTracker(IClock clock)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public void GrantUnlock(string ruleId, int graceMinutes, bool relockOnExit, int? processId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ruleId);

        lock (_sync)
        {
            DateTimeOffset? expires = graceMinutes > 0
                ? _clock.UtcNow.AddMinutes(graceMinutes)
                : null;

            var session = new UnlockSession
            {
                ExpiresUtc = expires,
                RelockOnExit = relockOnExit,
                HasObservedProcess = processId.HasValue
            };

            if (processId.HasValue)
            {
                session.AuthorizedPids.Add(processId.Value);
            }

            _sessions[ruleId] = session;
        }
    }

    public bool IsUnlocked(string ruleId, IReadOnlyCollection<int>? activeProcessIds = null)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return false;
        }

        lock (_sync)
        {
            if (!_sessions.TryGetValue(ruleId, out UnlockSession? session))
            {
                return false;
            }

            if (session.ExpiresUtc.HasValue && _clock.UtcNow >= session.ExpiresUtc.Value)
            {
                _sessions.Remove(ruleId);
                return false;
            }

            if (activeProcessIds is not null)
            {
                if (activeProcessIds.Count > 0)
                {
                    session.HasObservedProcess = true;
                }
                else if (session.RelockOnExit && session.HasObservedProcess)
                {
                    _sessions.Remove(ruleId);
                    return false;
                }
            }

            return true;
        }
    }

    public void RevokeUnlock(string ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return;
        }

        lock (_sync)
        {
            _sessions.Remove(ruleId);
        }
    }

    public int RevokeAll()
    {
        lock (_sync)
        {
            int count = _sessions.Count;
            _sessions.Clear();
            return count;
        }
    }

    public IReadOnlyCollection<string> GetUnlockedRuleIds()
    {
        lock (_sync)
        {
            DateTimeOffset now = _clock.UtcNow;
            var expired = _sessions
                .Where(kvp => kvp.Value.ExpiresUtc.HasValue && now >= kvp.Value.ExpiresUtc.Value)
                .Select(kvp => kvp.Key)
                .ToList();
            foreach (string key in expired)
            {
                _sessions.Remove(key);
            }

            return _sessions.Keys.ToArray();
        }
    }
}
