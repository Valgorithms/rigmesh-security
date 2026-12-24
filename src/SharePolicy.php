<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;

/**
 * Owner-controlled resource sharing and remote-control policy.
 * Default-closed: nothing is exposed to the network until explicitly enabled.
 */
final class SharePolicy
{
    private bool $emergencyStopped = false;

    /**
     * @param list<CapabilityScope> $enabledScopes
     * @param list<DeviceKind> $allowedDeviceKinds
     * @param list<string> $allowedWorkloads
     * @param list<string> $allowedStorageShares
     */
    public function __construct(
        public readonly bool $networkEnabled = false,
        public readonly array $enabledScopes = [],
        public readonly array $allowedDeviceKinds = [],
        public readonly array $allowedWorkloads = [],
        public readonly int $maxDutyCyclePercent = 50,
        public readonly bool $allowOnBattery = false,
        public readonly int $minBatteryPercent = 40,
        public readonly array $allowedStorageShares = [],
        public readonly int $maxTransferBytesPerOp = 67_108_864,
        public readonly bool $allowStorageWriteOnBattery = false,
        public readonly int $maxSharedRamBytes = 1_073_741_824,
        public readonly float $minHostFreeRamPercent = 20.0,
        public readonly bool $allowRamPoolOnBattery = false,
    ) {
    }

    public static function localOnly(): self
    {
        return new self(networkEnabled: false);
    }

    public function triggerEmergencyStop(): void
    {
        $this->emergencyStopped = true;
    }

    public function clearEmergencyStop(): void
    {
        $this->emergencyStopped = false;
    }

    public function isEmergencyStopped(): bool
    {
        return $this->emergencyStopped;
    }

    /**
     * @param array{
     *   device_kind?: DeviceKind,
     *   workload_id?: string,
     *   current_duty_percent?: float,
     *   on_battery?: bool,
     *   battery_percent?: int,
     *   share_id?: string,
     *   transfer_bytes?: int,
     *   projected_ram_bytes?: int,
     *   host_free_ram_percent?: float
     * } $context
     */
    public function authorize(TrustedPeer $peer, CapabilityScope $scope, array $context = []): PolicyDecision
    {
        if ($this->emergencyStopped) {
            return new PolicyDecision(false, 'Emergency stop is active on this machine.');
        }
        if (!$this->networkEnabled) {
            return new PolicyDecision(false, 'Network sharing is disabled by default.');
        }
        if ($peer->revoked) {
            return new PolicyDecision(false, 'Peer has been revoked.');
        }
        if (!in_array($scope, $this->enabledScopes, true)) {
            return new PolicyDecision(false, "Host policy does not enable scope '{$scope->value}'.");
        }
        if (!$peer->hasScope($scope)) {
            return new PolicyDecision(false, "Peer is not granted scope '{$scope->value}'.");
        }

        if ($scope === CapabilityScope::Compute) {
            if (($context['on_battery'] ?? false) === true) {
                if (!$this->allowOnBattery) {
                    return new PolicyDecision(false, 'Refusing compute offload while running on battery.');
                }
                $pct = $context['battery_percent'] ?? 0;
                if ($pct < $this->minBatteryPercent) {
                    return new PolicyDecision(false, "Battery ({$pct}%) is below policy floor ({$this->minBatteryPercent}%).");
                }
            }

            $duty = (float) ($context['current_duty_percent'] ?? 0.0);
            if ($duty >= $this->maxDutyCyclePercent) {
                return new PolicyDecision(false, "Host duty cycle ({$duty}%) reached cap ({$this->maxDutyCyclePercent}%).");
            }

            if (isset($context['device_kind']) && $this->allowedDeviceKinds !== [] && !in_array($context['device_kind'], $this->allowedDeviceKinds, true)) {
                return new PolicyDecision(false, "Device kind '{$context['device_kind']->value}' is not shareable under host policy.");
            }

            if (isset($context['workload_id']) && $this->allowedWorkloads !== [] && !in_array($context['workload_id'], $this->allowedWorkloads, true)) {
                return new PolicyDecision(false, "Workload '{$context['workload_id']}' is not allowlisted.");
            }
        }

        if (
            $scope === CapabilityScope::StorageRead
            || $scope === CapabilityScope::StorageWrite
            || $scope === CapabilityScope::StorageDelete
        ) {
            if (
                isset($context['share_id'])
                && $this->allowedStorageShares !== []
                && !in_array((string) $context['share_id'], $this->allowedStorageShares, true)
            ) {
                return new PolicyDecision(false, "Storage share '{$context['share_id']}' is not allowlisted.");
            }

            if (
                $this->maxTransferBytesPerOp > 0
                && isset($context['transfer_bytes'])
                && (int) $context['transfer_bytes'] > $this->maxTransferBytesPerOp
            ) {
                return new PolicyDecision(
                    false,
                    "Transfer size ({$context['transfer_bytes']} bytes) exceeds per-op cap ({$this->maxTransferBytesPerOp} bytes)."
                );
            }

            if (
                ($scope === CapabilityScope::StorageWrite || $scope === CapabilityScope::StorageDelete)
                && ($context['on_battery'] ?? false) === true
                && !$this->allowStorageWriteOnBattery
            ) {
                return new PolicyDecision(false, 'Refusing remote storage write/delete while running on battery.');
            }
        }

        if ($scope === CapabilityScope::RamPoolWrite) {
            if (($context['on_battery'] ?? false) === true && !$this->allowRamPoolOnBattery) {
                return new PolicyDecision(false, 'Refusing remote RAM allocation while running on battery.');
            }

            if (
                $this->maxSharedRamBytes > 0
                && isset($context['projected_ram_bytes'])
                && (int) $context['projected_ram_bytes'] > $this->maxSharedRamBytes
            ) {
                return new PolicyDecision(
                    false,
                    "Projected RAM usage ({$context['projected_ram_bytes']} bytes) exceeds shared RAM cap ({$this->maxSharedRamBytes} bytes)."
                );
            }

            if (
                isset($context['host_free_ram_percent'])
                && (float) $context['host_free_ram_percent'] < $this->minHostFreeRamPercent
            ) {
                return new PolicyDecision(
                    false,
                    "Host free RAM ({$context['host_free_ram_percent']}%) is below floor ({$this->minHostFreeRamPercent}%)."
                );
            }
        }

        return new PolicyDecision(true, 'Authorized.');
    }
}
