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
     * @param list<int> $allowedTunnelPorts
     * @param list<string> $allowedLanTargets
     * @param list<int> $allowedProxyPorts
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
        public readonly array $allowedTunnelPorts = [],
        public readonly array $allowedLanTargets = [],
        public readonly bool $allowInternetProxy = false,
        public readonly bool $allowProxyOnBattery = false,
        public readonly bool $allowProxyOnMetered = false,
        public readonly int $maxProxyBitrateKbps = 25_000,
        public readonly int $maxConcurrentNetStreams = 64,
        public readonly array $allowedProxyPorts = [80, 443],
        public readonly bool $allowVpnExit = false,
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

        if (
            $scope === CapabilityScope::NetTunnelLoopback
            || $scope === CapabilityScope::NetLanForward
            || $scope === CapabilityScope::NetInternetProxy
            || $scope === CapabilityScope::NetVpnExit
        ) {
            if (
                $this->maxConcurrentNetStreams > 0
                && isset($context['active_net_streams'])
                && (int) $context['active_net_streams'] >= $this->maxConcurrentNetStreams
            ) {
                return new PolicyDecision(
                    false,
                    "Active network stream cap reached ({$this->maxConcurrentNetStreams})."
                );
            }
        }

        if ($scope === CapabilityScope::NetTunnelLoopback) {
            if ($this->allowedTunnelPorts === []) {
                return new PolicyDecision(false, 'No loopback tunnel target ports are allowlisted.');
            }
            if (isset($context['target_port'])) {
                $port = (int) $context['target_port'];
                if ($port < 1024 || $port > 65535 || !in_array($port, $this->allowedTunnelPorts, true)) {
                    return new PolicyDecision(false, "Loopback tunnel port {$port} is not allowlisted.");
                }
            }
        }

        if ($scope === CapabilityScope::NetLanForward) {
            if ($this->allowedLanTargets === []) {
                return new PolicyDecision(false, 'LAN target forwarding is disabled (no allowlisted LAN targets).');
            }
            if (($context['lan_target_matched'] ?? false) !== true) {
                return new PolicyDecision(false, 'Requested LAN target is not allowlisted.');
            }
        }

        if ($scope === CapabilityScope::NetInternetProxy) {
            if (!$this->allowInternetProxy) {
                return new PolicyDecision(false, 'Internet exit proxy is disabled by host SharePolicy.');
            }
            if (($context['on_battery'] ?? false) === true) {
                if (!$this->allowProxyOnBattery) {
                    return new PolicyDecision(false, 'Refusing internet proxy egress while running on battery.');
                }
                $pct = (int) ($context['battery_percent'] ?? 0);
                if ($pct < $this->minBatteryPercent) {
                    return new PolicyDecision(false, "Battery ({$pct}%) is below policy floor ({$this->minBatteryPercent}%).");
                }
            }
            if (($context['on_metered_network'] ?? false) === true && !$this->allowProxyOnMetered) {
                return new PolicyDecision(false, 'Refusing internet proxy egress on a metered network.');
            }
            if (($context['target_is_non_public'] ?? false) === true) {
                return new PolicyDecision(false, 'Blocked non-public/private destination on internet proxy (SSRF guard).');
            }
            if (isset($context['target_port']) && $this->allowedProxyPorts !== []) {
                $port = (int) $context['target_port'];
                if (!in_array($port, $this->allowedProxyPorts, true)) {
                    return new PolicyDecision(false, "Internet proxy destination port {$port} is not allowlisted.");
                }
            }
        }

        if ($scope === CapabilityScope::NetVpnExit) {
            if (!$this->allowVpnExit) {
                return new PolicyDecision(false, 'L3 VPN exit routing is disabled by host SharePolicy.');
            }
            if (($context['on_battery'] ?? false) === true) {
                if (!$this->allowProxyOnBattery) {
                    return new PolicyDecision(false, 'Refusing VPN exit routing while running on battery.');
                }
                $pct = (int) ($context['battery_percent'] ?? 0);
                if ($pct < $this->minBatteryPercent) {
                    return new PolicyDecision(false, "Battery ({$pct}%) is below policy floor ({$this->minBatteryPercent}%).");
                }
            }
            if (($context['on_metered_network'] ?? false) === true && !$this->allowProxyOnMetered) {
                return new PolicyDecision(false, 'Refusing VPN exit routing on a metered network.');
            }
        }

        return new PolicyDecision(true, 'Authorized.');
    }
}
