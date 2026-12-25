<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;

/**
 * Owner-controlled resource sharing and remote-control policy.
 * Default-closed: nothing is exposed to the network or WAN until explicitly enabled.
 */
final class SharePolicy
{
    private bool $emergencyStopped = false;

    /**
     * @param list<CapabilityScope> $enabledScopes
     * @param list<DeviceKind> $allowedDeviceKinds
     * @param list<string> $allowedWorkloads
     * @param list<string> $allowedStorageShares
     * @param list<string> $allowedGuestApplications
     * @param list<string> $allowedAudioDevices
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
        public readonly bool $wanEnabled = false,
        public readonly bool $allowGuestSharing = false,
        public readonly int $maxConcurrentGuests = 1,
        public readonly int $maxWanBitrateKbps = 25_000,
        public readonly array $allowedGuestApplications = [],
        public readonly array $allowedAudioDevices = [],
        public readonly bool $allowRemoteMicCapture = false,
        public readonly int $maxAudioStreamBitrateKbps = 512,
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
     *   host_free_ram_percent?: float,
     *   network_scope?: NetworkScope,
     *   application_id?: string,
     *   active_guest_count?: int,
     *   now_unix?: int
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
        if ($peer->isExpired($context['now_unix'] ?? null)) {
            return new PolicyDecision(false, 'Peer trust grant has expired.');
        }

        $netScope = $context['network_scope'] ?? null;
        if (($netScope === NetworkScope::WanDirect || $netScope === NetworkScope::WanRelayed) && !$this->wanEnabled) {
            return new PolicyDecision(false, 'WAN/internet sharing is disabled by default.');
        }

        if ($peer->trustTier !== PeerTrustTier::OwnerDevice) {
            if (!$this->allowGuestSharing) {
                return new PolicyDecision(false, 'Guest/friend sharing is disabled by default.');
            }
            if ($peer->trustTier === PeerTrustTier::TimeBoxedGuest && in_array($scope, GuestSessionManager::FORBIDDEN_GUEST_SCOPES, true)) {
                return new PolicyDecision(false, "Guest peers cannot use privileged scope '{$scope->value}'.");
            }
            if (isset($context['active_guest_count']) && (int) $context['active_guest_count'] > $this->maxConcurrentGuests) {
                return new PolicyDecision(false, 'Maximum concurrent guest limit reached.');
            }
            if (isset($context['application_id'])) {
                $appId = (string) $context['application_id'];
                if ($this->allowedGuestApplications !== [] && !in_array($appId, $this->allowedGuestApplications, true)) {
                    return new PolicyDecision(false, "Application '{$appId}' is not allowlisted for guest access.");
                }
                if ($peer->allowedApplications !== [] && !in_array($appId, $peer->allowedApplications, true)) {
                    return new PolicyDecision(false, "Application '{$appId}' is not granted to this guest session.");
                }
            }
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

        if (
            $scope === CapabilityScope::AudioRead
            || $scope === CapabilityScope::AudioWrite
            || $scope === CapabilityScope::AudioControl
        ) {
            if (
                isset($context['audio_device_id'])
                && $this->allowedAudioDevices !== []
                && !in_array((string) $context['audio_device_id'], $this->allowedAudioDevices, true)
            ) {
                return new PolicyDecision(false, "Audio device '{$context['audio_device_id']}' is not allowlisted.");
            }
        }

        if ($scope === CapabilityScope::AudioRead) {
            if (
                ($context['audio_device_kind'] ?? null) === 'microphone'
                && !$this->allowRemoteMicCapture
            ) {
                return new PolicyDecision(false, 'Remote microphone capture is disabled by host SharePolicy.');
            }
        }

        if ($scope === CapabilityScope::AudioRead || $scope === CapabilityScope::AudioWrite) {
            if (
                $this->maxAudioStreamBitrateKbps > 0
                && isset($context['audio_bitrate_kbps'])
                && (int) $context['audio_bitrate_kbps'] > $this->maxAudioStreamBitrateKbps
            ) {
                return new PolicyDecision(
                    false,
                    "Audio bitrate ({$context['audio_bitrate_kbps']} kbps) exceeds cap ({$this->maxAudioStreamBitrateKbps} kbps)."
                );
            }
        }

        return new PolicyDecision(true, 'Authorized.');
    }
}
