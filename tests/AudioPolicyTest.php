<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\GuestSessionManager;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustedPeer;
use Valgorithms\Rigmesh\Security\TrustStore;

final class AudioPolicyTest extends TestCase
{
    private function makeOwnerPeer(array $scopes): TrustedPeer
    {
        $id = DeviceIdentity::generate();

        return new TrustedPeer(
            peerId: $id->peerId,
            publicKey: $id->publicKey,
            label: 'owner-peer',
            grantedScopes: $scopes,
            trustTier: PeerTrustTier::OwnerDevice,
        );
    }

    public function testDefaultDeniesRemoteMicrophoneCaptureAndAllowsWhenOptedIn(): void
    {
        $peer = $this->makeOwnerPeer([CapabilityScope::AudioRead]);

        $deniedPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::AudioRead],
            allowRemoteMicCapture: false,
        );
        $decision = $deniedPolicy->authorize($peer, CapabilityScope::AudioRead, [
            'audio_device_id' => 'mic-1',
            'audio_device_kind' => 'microphone',
        ]);
        self::assertFalse($decision->allowed);
        self::assertStringContainsString('microphone', strtolower($decision->reason));

        $allowedPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::AudioRead],
            allowedAudioDevices: ['mic-1'],
            allowRemoteMicCapture: true,
            maxAudioStreamBitrateKbps: 256,
        );
        self::assertTrue($allowedPolicy->authorize($peer, CapabilityScope::AudioRead, [
            'audio_device_id' => 'mic-1',
            'audio_device_kind' => 'microphone',
            'audio_bitrate_kbps' => 192,
        ])->allowed);
    }

    public function testEnforcesAllowlistBitrateCapAndEmergencyStop(): void
    {
        $peer = $this->makeOwnerPeer([
            CapabilityScope::AudioRead,
            CapabilityScope::AudioWrite,
            CapabilityScope::AudioControl,
        ]);
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [
                CapabilityScope::AudioRead,
                CapabilityScope::AudioWrite,
                CapabilityScope::AudioControl,
            ],
            allowedAudioDevices: ['spk-1'],
            maxAudioStreamBitrateKbps: 320,
        );

        self::assertFalse($policy->authorize($peer, CapabilityScope::AudioWrite, [
            'audio_device_id' => 'spk-other',
        ])->allowed);
        self::assertFalse($policy->authorize($peer, CapabilityScope::AudioWrite, [
            'audio_device_id' => 'spk-1',
            'audio_bitrate_kbps' => 512,
        ])->allowed);
        self::assertTrue($policy->authorize($peer, CapabilityScope::AudioWrite, [
            'audio_device_id' => 'spk-1',
            'audio_bitrate_kbps' => 256,
        ])->allowed);

        $policy->triggerEmergencyStop();
        self::assertFalse($policy->authorize($peer, CapabilityScope::AudioControl, [
            'audio_device_id' => 'spk-1',
        ])->allowed);
    }

    public function testGuestsCannotReceiveAudioControlScope(): void
    {
        $manager = new GuestSessionManager();
        $grant = $manager->issueInvite(
            trustTier: PeerTrustTier::TimeBoxedGuest,
            requestedScopes: [
                CapabilityScope::AudioObserve,
                CapabilityScope::AudioRead,
                CapabilityScope::AudioControl,
            ],
        );

        self::assertContains(CapabilityScope::AudioObserve, $grant->grantedScopes);
        self::assertContains(CapabilityScope::AudioRead, $grant->grantedScopes);
        self::assertNotContains(CapabilityScope::AudioControl, $grant->grantedScopes);

        $guest = DeviceIdentity::generate();
        $trust = new TrustStore();
        $manager->redeemInvite($grant->inviteCode, $guest->publicKey, 'guest-1', $trust);
        $peer = $trust->get($guest->peerId);
        self::assertNotNull($peer);
        self::assertFalse($peer->hasScope(CapabilityScope::AudioControl));
    }
}
