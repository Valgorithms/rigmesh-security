<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security\Policy;

/**
 * Deterministic enforcer for guest session duration, sliding-window ops/min rate limits,
 * virtual-display isolation, and FPS/bitrate/memory/CPU caps.
 *
 * Returns structured decisions without leaking host machine identifiers.
 */
final class GuestQuotaEnforcer
{
    private const float RATE_WINDOW_SECONDS = 60.0;

    /** @var array<string, list<float>> guestId => monotonic/unix op timestamps */
    private array $opTimestamps = [];

    public function __construct(
        public readonly GuestQuotaPolicy $policy = new GuestQuotaPolicy(),
    ) {
    }

    /**
     * Evaluates a guest resource or operation request against the active quota policy.
     *
     * @param array{
     *   fps?: int,
     *   bitrate_kbps?: int,
     *   memory_mb?: int,
     *   cpu_percent?: float,
     *   session_started_at_unix?: int|float,
     *   session_elapsed_seconds?: int|float,
     *   virtual_display?: bool,
     *   display_mode?: string,
     *   consume_op?: bool
     * } $request
     * @return array{
     *   allowed: bool,
     *   action: 'allow'|'clamp'|'deny',
     *   reasons: list<string>,
     *   effective: array{
     *     fps: int,
     *     bitrate_kbps: int,
     *     memory_mb: int,
     *     cpu_percent: float,
     *     virtual_display: bool,
     *     session_remaining_seconds: int|null,
     *     ops_in_window: int,
     *     max_ops_per_minute: int
     *   }
     * }
     */
    public function evaluate(
        string $guestId,
        array $request = [],
        ?float $nowUnix = null,
        ?bool $denyOnExceed = null,
    ): array {
        $now = $nowUnix ?? microtime(true);
        $strictDeny = $denyOnExceed ?? $this->policy->denyOnExceed;
        $consumeOp = ($request['consume_op'] ?? true) === true;

        $denyReasons = [];
        $clampReasons = [];

        // 1. Sliding-window ops/min rate limit
        $this->pruneOps($guestId, $now);
        $opsCount = count($this->opTimestamps[$guestId] ?? []);
        $rateLimitExceeded = $consumeOp && $opsCount >= $this->policy->maxOpsPerMinute;
        if ($rateLimitExceeded) {
            $denyReasons[] = "Guest operation rate limit exceeded ({$this->policy->maxOpsPerMinute} ops/min).";
        } elseif ($consumeOp) {
            $this->opTimestamps[$guestId][] = $now;
            $opsCount++;
        }

        // 2. Session duration cap
        $elapsed = null;
        if (isset($request['session_elapsed_seconds'])) {
            $elapsed = max(0.0, (float) $request['session_elapsed_seconds']);
        } elseif (isset($request['session_started_at_unix'])) {
            $elapsed = max(0.0, $now - (float) $request['session_started_at_unix']);
        }

        $remainingSeconds = null;
        if ($elapsed !== null) {
            $remainingSeconds = max(0, (int) floor($this->policy->maxSessionSeconds - $elapsed));
            if ($elapsed >= (float) $this->policy->maxSessionSeconds) {
                $denyReasons[] = "Guest session duration limit exceeded ({$this->policy->maxSessionSeconds}s).";
            }
        }

        // 3. Virtual display isolation
        $requestedVirtualDisplay = true;
        if (array_key_exists('virtual_display', $request) && $request['virtual_display'] === false) {
            $requestedVirtualDisplay = false;
        }
        if (isset($request['display_mode']) && strtolower(trim((string) $request['display_mode'])) !== 'virtual') {
            $requestedVirtualDisplay = false;
        }
        if ($this->policy->virtualDisplayOnly && !$requestedVirtualDisplay) {
            $denyReasons[] = 'Physical display access is denied; virtual display only is enforced.';
        }

        // 4. Resource caps (clamp by default, or deny when strictDeny is enabled)
        $effectiveFps = array_key_exists('fps', $request)
            ? max(0, (int) $request['fps'])
            : $this->policy->maxFps;
        if ($effectiveFps > $this->policy->maxFps) {
            if ($strictDeny) {
                $denyReasons[] = "Requested FPS ({$effectiveFps}) exceeds cap ({$this->policy->maxFps}).";
            } else {
                $clampReasons[] = "Requested FPS ({$effectiveFps}) exceeds cap ({$this->policy->maxFps}); clamped.";
            }
            $effectiveFps = $this->policy->maxFps;
        }

        $effectiveBitrateKbps = array_key_exists('bitrate_kbps', $request)
            ? max(0, (int) $request['bitrate_kbps'])
            : $this->policy->maxBitrateKbps;
        if ($effectiveBitrateKbps > $this->policy->maxBitrateKbps) {
            if ($strictDeny) {
                $denyReasons[] = "Requested bitrate ({$effectiveBitrateKbps} kbps) exceeds cap ({$this->policy->maxBitrateKbps} kbps).";
            } else {
                $clampReasons[] = "Requested bitrate ({$effectiveBitrateKbps} kbps) exceeds cap ({$this->policy->maxBitrateKbps} kbps); clamped.";
            }
            $effectiveBitrateKbps = $this->policy->maxBitrateKbps;
        }

        $effectiveMemoryMb = array_key_exists('memory_mb', $request)
            ? max(0, (int) $request['memory_mb'])
            : $this->policy->maxMemoryMb;
        if ($effectiveMemoryMb > $this->policy->maxMemoryMb) {
            if ($strictDeny) {
                $denyReasons[] = "Requested memory ({$effectiveMemoryMb} MB) exceeds cap ({$this->policy->maxMemoryMb} MB).";
            } else {
                $clampReasons[] = "Requested memory ({$effectiveMemoryMb} MB) exceeds cap ({$this->policy->maxMemoryMb} MB); clamped.";
            }
            $effectiveMemoryMb = $this->policy->maxMemoryMb;
        }

        $effectiveCpuPercent = array_key_exists('cpu_percent', $request)
            ? (float) $request['cpu_percent']
            : $this->policy->maxCpuPercent;
        if (!is_finite($effectiveCpuPercent) || $effectiveCpuPercent < 0.0) {
            $denyReasons[] = 'Requested CPU percent must be a finite non-negative number.';
            $effectiveCpuPercent = 0.0;
        } elseif ($effectiveCpuPercent > $this->policy->maxCpuPercent) {
            if ($strictDeny) {
                $denyReasons[] = "Requested CPU ({$effectiveCpuPercent}%) exceeds cap ({$this->policy->maxCpuPercent}%).";
            } else {
                $clampReasons[] = "Requested CPU ({$effectiveCpuPercent}%) exceeds cap ({$this->policy->maxCpuPercent}%); clamped.";
            }
            $effectiveCpuPercent = $this->policy->maxCpuPercent;
        }

        if ($denyReasons !== []) {
            return [
                'allowed' => false,
                'action' => 'deny',
                'reasons' => array_values(array_merge($denyReasons, $clampReasons)),
                'effective' => [
                    'fps' => 0,
                    'bitrate_kbps' => 0,
                    'memory_mb' => 0,
                    'cpu_percent' => 0.0,
                    'virtual_display' => $this->policy->virtualDisplayOnly,
                    'session_remaining_seconds' => $remainingSeconds,
                    'ops_in_window' => $opsCount,
                    'max_ops_per_minute' => $this->policy->maxOpsPerMinute,
                ],
            ];
        }

        $action = $clampReasons !== [] ? 'clamp' : 'allow';

        return [
            'allowed' => true,
            'action' => $action,
            'reasons' => $clampReasons,
            'effective' => [
                'fps' => $effectiveFps,
                'bitrate_kbps' => $effectiveBitrateKbps,
                'memory_mb' => $effectiveMemoryMb,
                'cpu_percent' => $effectiveCpuPercent,
                'virtual_display' => $requestedVirtualDisplay || $this->policy->virtualDisplayOnly,
                'session_remaining_seconds' => $remainingSeconds,
                'ops_in_window' => $opsCount,
                'max_ops_per_minute' => $this->policy->maxOpsPerMinute,
            ],
        ];
    }

    public function resetGuest(string $guestId): void
    {
        unset($this->opTimestamps[$guestId]);
    }

    private function pruneOps(string $guestId, float $now): void
    {
        if (!isset($this->opTimestamps[$guestId])) {
            return;
        }

        $cutoff = $now - self::RATE_WINDOW_SECONDS;
        $kept = array_values(array_filter(
            $this->opTimestamps[$guestId],
            static fn (float $ts): bool => $ts > $cutoff
        ));

        if ($kept === []) {
            unset($this->opTimestamps[$guestId]);
        } else {
            $this->opTimestamps[$guestId] = $kept;
        }
    }
}
