<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security\Policy;

use InvalidArgumentException;

/**
 * Immutable resource and rate quota configuration for guest sessions.
 */
final readonly class GuestQuotaPolicy
{
    public function __construct(
        public int $maxFps = 60,
        public int $maxBitrateKbps = 20_000,
        public int $maxSessionSeconds = 3_600,
        public int $maxMemoryMb = 4_096,
        public float $maxCpuPercent = 75.0,
        public bool $virtualDisplayOnly = true,
        public int $maxOpsPerMinute = 120,
        public bool $denyOnExceed = false,
    ) {
        if ($this->maxFps < 1) {
            throw new InvalidArgumentException('maxFps must be at least 1.');
        }
        if ($this->maxBitrateKbps < 1) {
            throw new InvalidArgumentException('maxBitrateKbps must be at least 1.');
        }
        if ($this->maxSessionSeconds < 1) {
            throw new InvalidArgumentException('maxSessionSeconds must be at least 1.');
        }
        if ($this->maxMemoryMb < 1) {
            throw new InvalidArgumentException('maxMemoryMb must be at least 1.');
        }
        if (!is_finite($this->maxCpuPercent) || $this->maxCpuPercent <= 0.0 || $this->maxCpuPercent > 100.0) {
            throw new InvalidArgumentException('maxCpuPercent must be in the range (0, 100].');
        }
        if ($this->maxOpsPerMinute < 1) {
            throw new InvalidArgumentException('maxOpsPerMinute must be at least 1.');
        }
    }

    /**
     * @return array{
     *   max_fps: int,
     *   max_bitrate_kbps: int,
     *   max_session_seconds: int,
     *   max_memory_mb: int,
     *   max_cpu_percent: float,
     *   virtual_display_only: bool,
     *   max_ops_per_minute: int,
     *   deny_on_exceed: bool
     * }
     */
    public function toArray(): array
    {
        return [
            'max_fps' => $this->maxFps,
            'max_bitrate_kbps' => $this->maxBitrateKbps,
            'max_session_seconds' => $this->maxSessionSeconds,
            'max_memory_mb' => $this->maxMemoryMb,
            'max_cpu_percent' => $this->maxCpuPercent,
            'virtual_display_only' => $this->virtualDisplayOnly,
            'max_ops_per_minute' => $this->maxOpsPerMinute,
            'deny_on_exceed' => $this->denyOnExceed,
        ];
    }
}
