<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security\Tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Security\AuthRateLimiter;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\GuestSessionManager;
use Valgorithms\Rigmesh\Security\PairingToken;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;

final class SecurityTest extends TestCase
{
    public function testIdentitySaveLoadAndSigningRoundTrip(): void
    {
        $id = DeviceIdentity::generate();
        $tmpFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-id-' . bin2hex(random_bytes(4)) . '.json';

        try {
            $id->saveToFile($tmpFile);
            $loaded = DeviceIdentity::loadFromFile($tmpFile);

            self::assertSame($id->peerId, $loaded->peerId);
            $sig = $loaded->sign('rigmesh-message');
            self::assertTrue(DeviceIdentity::verify('rigmesh-message', $sig, $id->publicKey));
            self::assertFalse(DeviceIdentity::verify('tampered', $sig, $id->publicKey));
        } finally {
            @unlink($tmpFile);
        }
    }

    public function testPairingTokenIsSingleUseTimeBoundedAndRateLimited(): void
    {
        $token = PairingToken::generate(ttlSeconds: 60, nowUnix: 1000);
        self::assertFalse($token->verifyAndConsume('WRONG-CODE-0000-0000', 1010));
        self::assertFalse($token->verifyAndConsume($token->code, 1061));
        self::assertTrue($token->verifyAndConsume(strtolower($token->code), 1030));
        self::assertFalse($token->verifyAndConsume($token->code, 1031));

        $limiter = new AuthRateLimiter(maxFailures: 3, windowSeconds: 60.0);
        self::assertFalse($limiter->isBlocked('peer-a', 100.0));
        $limiter->recordFailure('peer-a', 101.0);
        $limiter->recordFailure('peer-a', 102.0);
        $limiter->recordFailure('peer-a', 103.0);
        self::assertTrue($limiter->isBlocked('peer-a', 104.0));
        self::assertFalse($limiter->isBlocked('peer-a', 170.0));
    }

    public function testMutualAuthHandshakeAndReplayTamperProtection(): void
    {
        $desktopId = DeviceIdentity::generate();
        $laptopId = DeviceIdentity::generate();

        $desktopTrust = new TrustStore();
        $desktopTrust->trust($laptopId->publicKey, 'laptop', [CapabilityScope::Compute]);

        $laptopTrust = new TrustStore();
        $laptopTrust->trust($desktopId->publicKey, 'desktop', [CapabilityScope::Compute]);

        $serverHs = new SessionHandshake($laptopId, $laptopTrust, isServer: true);
        $clientHs = new SessionHandshake($desktopId, $desktopTrust, isServer: false);

        $serverSession = $serverHs->complete($clientHs->createHello());
        $clientSession = $clientHs->complete($serverHs->createHello());

        $cipher = $clientSession->encrypt('tensor-payload-1');
        self::assertSame('tensor-payload-1', $serverSession->decrypt($cipher));

        // Replay must fail
        try {
            $serverSession->decrypt($cipher);
            self::fail('Expected replay rejection.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('Replay', $e->getMessage());
        }

        // Tampered ciphertext must fail
        $cipher2 = $serverSession->encrypt('result-payload-2');
        $tampered = $cipher2;
        $tampered[strlen($tampered) - 1] = chr(ord($tampered[strlen($tampered) - 1]) ^ 0xFF);
        try {
            $clientSession->decrypt($tampered);
            self::fail('Expected AEAD tag failure.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('authentication', $e->getMessage());
        }
    }

    public function testRevokedPeerIsRejectedDuringHandshake(): void
    {
        $a = DeviceIdentity::generate();
        $b = DeviceIdentity::generate();

        $trust = new TrustStore();
        $trusted = $trust->trust($b->publicKey, 'peer-b', [CapabilityScope::Observe]);
        self::assertTrue($trust->revoke($trusted->peerId));

        $hsA = new SessionHandshake($a, $trust, isServer: true);
        $hsB = new SessionHandshake($b, new TrustStore(), isServer: false);

        $this->expectException(RuntimeException::class);
        $hsA->complete($hsB->createHello());
    }

    public function testSharePolicyDefaultsClosedAndEnforcesCapsBatteryAndKillSwitch(): void
    {
        $peerId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $peer = $trust->trust($peerId->publicKey, 'desktop', [CapabilityScope::Compute, CapabilityScope::Observe]);

        $defaultPolicy = SharePolicy::localOnly();
        self::assertFalse($defaultPolicy->authorize($peer, CapabilityScope::Compute)->allowed);

        $npuOnly = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::Compute, CapabilityScope::Observe],
            allowedDeviceKinds: [DeviceKind::Npu],
            allowedWorkloads: ['ml.small_rt'],
            maxDutyCyclePercent: 50,
            allowOnBattery: false,
        );

        self::assertTrue($npuOnly->authorize($peer, CapabilityScope::Compute, [
            'device_kind' => DeviceKind::Npu,
            'workload_id' => 'ml.small_rt',
            'current_duty_percent' => 25.0,
            'on_battery' => false,
        ])->allowed);

        self::assertFalse($npuOnly->authorize($peer, CapabilityScope::Compute, [
            'device_kind' => DeviceKind::Dgpu,
            'workload_id' => 'ml.small_rt',
        ])->allowed);

        self::assertFalse($npuOnly->authorize($peer, CapabilityScope::Compute, [
            'device_kind' => DeviceKind::Npu,
            'workload_id' => 'ml.small_rt',
            'on_battery' => true,
        ])->allowed);

        self::assertFalse($npuOnly->authorize($peer, CapabilityScope::Compute, [
            'device_kind' => DeviceKind::Npu,
            'workload_id' => 'ml.small_rt',
            'current_duty_percent' => 55.0,
        ])->allowed);

        $npuOnly->triggerEmergencyStop();
        self::assertFalse($npuOnly->authorize($peer, CapabilityScope::Observe)->allowed);
    }

    public function testSharePolicyEnforcesStorageScopesAllowlistTransferCapBatteryAndKillSwitch(): void
    {
        $peerId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $readOnlyPeer = $trust->trust($peerId->publicKey, 'reader', [CapabilityScope::StorageRead]);
        $rwPeerId = DeviceIdentity::generate();
        $rwPeer = $trust->trust($rwPeerId->publicKey, 'writer', [
            CapabilityScope::StorageRead,
            CapabilityScope::StorageWrite,
            CapabilityScope::StorageDelete,
        ]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StorageRead, CapabilityScope::StorageWrite, CapabilityScope::StorageDelete],
            allowedStorageShares: ['models', 'captures'],
            maxTransferBytesPerOp: 1_048_576,
            allowStorageWriteOnBattery: false,
        );

        // Read-only peer can read allowlisted share within cap, cannot write or delete
        self::assertTrue($policy->authorize($readOnlyPeer, CapabilityScope::StorageRead, [
            'share_id' => 'models',
            'transfer_bytes' => 4_096,
            'on_battery' => true,
        ])->allowed);
        self::assertFalse($policy->authorize($readOnlyPeer, CapabilityScope::StorageWrite, [
            'share_id' => 'models',
            'transfer_bytes' => 4_096,
        ])->allowed);
        self::assertFalse($policy->authorize($readOnlyPeer, CapabilityScope::StorageDelete, [
            'share_id' => 'models',
        ])->allowed);

        // Non-allowlisted share denied
        self::assertFalse($policy->authorize($rwPeer, CapabilityScope::StorageRead, [
            'share_id' => 'private',
        ])->allowed);

        // Transfer cap enforced
        self::assertFalse($policy->authorize($rwPeer, CapabilityScope::StorageWrite, [
            'share_id' => 'models',
            'transfer_bytes' => 2_097_152,
        ])->allowed);

        // Battery blocks write/delete when allowStorageWriteOnBattery is false
        self::assertFalse($policy->authorize($rwPeer, CapabilityScope::StorageWrite, [
            'share_id' => 'models',
            'transfer_bytes' => 1_024,
            'on_battery' => true,
        ])->allowed);
        self::assertFalse($policy->authorize($rwPeer, CapabilityScope::StorageDelete, [
            'share_id' => 'models',
            'on_battery' => true,
        ])->allowed);

        // Allowed off battery
        self::assertTrue($policy->authorize($rwPeer, CapabilityScope::StorageWrite, [
            'share_id' => 'captures',
            'transfer_bytes' => 1_048_576,
            'on_battery' => false,
        ])->allowed);
        self::assertTrue($policy->authorize($rwPeer, CapabilityScope::StorageDelete, [
            'share_id' => 'captures',
            'on_battery' => false,
        ])->allowed);

        // Emergency stop immediately blocks reads too
        $policy->triggerEmergencyStop();
        self::assertFalse($policy->authorize($readOnlyPeer, CapabilityScope::StorageRead, [
            'share_id' => 'models',
        ])->allowed);
    }

    public function testSharePolicyEnforcesRamPoolCapPressureBatteryAndKillSwitch(): void
    {
        $readerId = DeviceIdentity::generate();
        $writerId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $reader = $trust->trust($readerId->publicKey, 'ram-reader', [CapabilityScope::RamPoolRead]);
        $writer = $trust->trust($writerId->publicKey, 'ram-writer', [CapabilityScope::RamPoolRead, CapabilityScope::RamPoolWrite]);

        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::RamPoolRead, CapabilityScope::RamPoolWrite],
            maxSharedRamBytes: 1_048_576,
            minHostFreeRamPercent: 25.0,
            allowRamPoolOnBattery: false,
        );

        self::assertTrue($policy->authorize($reader, CapabilityScope::RamPoolRead, ['on_battery' => true])->allowed);
        self::assertFalse($policy->authorize($reader, CapabilityScope::RamPoolWrite)->allowed);

        self::assertFalse($policy->authorize($writer, CapabilityScope::RamPoolWrite, [
            'on_battery' => true,
            'projected_ram_bytes' => 4_096,
            'host_free_ram_percent' => 50.0,
        ])->allowed);

        self::assertFalse($policy->authorize($writer, CapabilityScope::RamPoolWrite, [
            'projected_ram_bytes' => 2_097_152,
            'host_free_ram_percent' => 50.0,
        ])->allowed);

        self::assertFalse($policy->authorize($writer, CapabilityScope::RamPoolWrite, [
            'projected_ram_bytes' => 65_536,
            'host_free_ram_percent' => 15.0,
        ])->allowed);

        self::assertTrue($policy->authorize($writer, CapabilityScope::RamPoolWrite, [
            'projected_ram_bytes' => 65_536,
            'host_free_ram_percent' => 45.0,
            'on_battery' => false,
        ])->allowed);

        $policy->triggerEmergencyStop();
        self::assertFalse($policy->authorize($reader, CapabilityScope::RamPoolRead)->allowed);
        self::assertFalse($policy->authorize($writer, CapabilityScope::RamPoolWrite)->allowed);
    }

    public function testUdpSlidingReplayWindowHandlesOutOfOrderDuplicatesStaleAndTamperedPackets(): void
    {
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'client', [CapabilityScope::StreamView]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::StreamView]);

        $serverHs = new SessionHandshake($serverId, $serverTrust, isServer: true);
        $clientHs = new SessionHandshake($clientId, $clientTrust, isServer: false);

        $serverSession = $serverHs->complete($clientHs->createHello(), allowOutOfOrderWindow: true);
        $clientSession = $clientHs->complete($serverHs->createHello(), allowOutOfOrderWindow: true);

        $packets = [];
        for ($i = 1; $i <= 70; $i++) {
            $packets[$i] = $clientSession->encrypt("frame-{$i}");
        }

        // Receive 3, then 1, then 2 (out-of-order inside window)
        self::assertSame('frame-3', $serverSession->decrypt($packets[3]));
        self::assertSame('frame-1', $serverSession->decrypt($packets[1]));
        self::assertSame('frame-2', $serverSession->decrypt($packets[2]));

        // Duplicate within window must be rejected
        try {
            $serverSession->decrypt($packets[2]);
            self::fail('Expected duplicate replay rejection.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('duplicate', $e->getMessage());
        }

        // Tampered high-sequence packet must NOT shift the replay window
        $tamperedHigh = $packets[70];
        $tamperedHigh[strlen($tamperedHigh) - 1] = chr(ord($tamperedHigh[strlen($tamperedHigh) - 1]) ^ 0xFF);
        try {
            $serverSession->decrypt($tamperedHigh);
            self::fail('Expected AEAD failure for tampered packet.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('authentication', $e->getMessage());
        }

        // Packet 4 must still be accepted because tampered packet 70 never shifted window
        self::assertSame('frame-4', $serverSession->decrypt($packets[4]));

        // Advance to packet 69, then confirm packet 5 (diff = 64) is stale and packet 6 (diff = 63) is accepted
        self::assertSame('frame-69', $serverSession->decrypt($packets[69]));
        try {
            $serverSession->decrypt($packets[5]);
            self::fail('Expected stale packet outside 64-packet window to be rejected.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('window', $e->getMessage());
        }
        self::assertSame('frame-6', $serverSession->decrypt($packets[6]));
        self::assertSame('frame-70', $serverSession->decrypt($packets[70]));
    }

    public function testHandshakeRejectsExpiredPeer(): void
    {
        $serverId = DeviceIdentity::generate();
        $guestId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust(
            $guestId->publicKey,
            'expired-guest',
            [CapabilityScope::StreamView],
            PeerTrustTier::TimeBoxedGuest,
            expiresAtUnix: 1000,
        );
        self::assertTrue($serverTrust->isTrusted($guestId->peerId, 1000));
        self::assertFalse($serverTrust->isTrusted($guestId->peerId, 1001));

        $guestTrust = new TrustStore();
        $guestTrust->trust($serverId->publicKey, 'host', [CapabilityScope::StreamView]);

        $serverHs = new SessionHandshake($serverId, $serverTrust, isServer: true);
        $guestHs = new SessionHandshake($guestId, $guestTrust, isServer: false);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('expired');
        $serverHs->complete($guestHs->createHello(), nowUnix: 1001);
    }

    public function testGuestSessionManagerLifecycleAndRateLimiting(): void
    {
        $guestId = DeviceIdentity::generate();
        $otherId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $manager = new GuestSessionManager(new AuthRateLimiter(maxFailures: 2, windowSeconds: 60.0));

        $grant = $manager->issueInvite(
            trustTier: PeerTrustTier::TimeBoxedGuest,
            requestedScopes: [
                CapabilityScope::StreamView,
                CapabilityScope::InputGamepad,
                CapabilityScope::Control,
                CapabilityScope::Lifecycle,
                CapabilityScope::EnvManage,
                CapabilityScope::StorageWrite,
                CapabilityScope::StorageDelete,
                CapabilityScope::RamPoolWrite,
            ],
            allowedApplications: ['demo-game'],
            ttlSeconds: 300,
            idleTimeoutSeconds: 60,
            maxBitrateKbps: 15_000,
            wanAllowed: true,
            nowUnix: 1000,
        );

        self::assertSame([CapabilityScope::StreamView, CapabilityScope::InputGamepad], $grant->grantedScopes);

        // Redeem once succeeds (case-insensitive)
        $session = $manager->redeemInvite(strtolower($grant->inviteCode), $guestId->publicKey, 'friend-1', $trust, 1010);
        self::assertTrue($manager->isSessionActive($session->sessionId, 1010));
        self::assertCount(1, $manager->activeSessions(1010));

        // Second redemption fails (single-use) and counts toward rate limit
        try {
            $manager->redeemInvite($grant->inviteCode, $otherId->publicKey, 'attacker', $trust, 1011);
            self::fail('Expected reused invite rejection.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('already used', $e->getMessage());
        }
        try {
            $manager->redeemInvite('BAD-CODE', $otherId->publicKey, 'attacker', $trust, 1012);
            self::fail('Expected bad invite rejection.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('invalid', $e->getMessage());
        }
        try {
            $manager->redeemInvite('BAD-CODE', $otherId->publicKey, 'attacker', $trust, 1013);
            self::fail('Expected rate-limit block.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('Too many failed', $e->getMessage());
        }

        // Idle expiry enforced unless touched
        self::assertFalse($manager->isSessionActive($session->sessionId, 1071));
        $manager->touchActivity($session->sessionId, 1050);
        self::assertTrue($manager->isSessionActive($session->sessionId, 1100));

        // Hard expiry enforced
        self::assertFalse($manager->isSessionActive($session->sessionId, 1301));

        // Kick revokes guest peer immediately
        self::assertTrue($manager->kickSession($session->sessionId, $trust));
        self::assertFalse($manager->isSessionActive($session->sessionId, 1051));
        self::assertFalse($trust->isTrusted($guestId->peerId, 1051));

        // kickAllGuests revokes remaining active guests
        $g2 = $manager->issueInvite(nowUnix: 1000, ttlSeconds: 300);
        $s2 = $manager->redeemInvite($g2->inviteCode, DeviceIdentity::generate()->publicKey, 'friend-2', $trust, 1010);
        self::assertSame(1, $manager->kickAllGuests($trust));
        self::assertFalse($manager->isSessionActive($s2->sessionId, 1011));
    }

    public function testSharePolicyEnforcesWanDefaultClosedAndGuestGuards(): void
    {
        $ownerKey = DeviceIdentity::generate();
        $guestKey = DeviceIdentity::generate();
        $friendKey = DeviceIdentity::generate();
        $trust = new TrustStore();

        $owner = $trust->trust($ownerKey->publicKey, 'owner-phone', [CapabilityScope::StreamView, CapabilityScope::Control]);
        $guest = $trust->trust(
            $guestKey->publicKey,
            'guest-1',
            [CapabilityScope::StreamView, CapabilityScope::InputGamepad, CapabilityScope::Control],
            PeerTrustTier::TimeBoxedGuest,
            expiresAtUnix: 2000,
            allowedApplications: ['game-a'],
        );
        $friend = $trust->trust(
            $friendKey->publicKey,
            'friend-1',
            [CapabilityScope::StreamView, CapabilityScope::InputGamepad],
            PeerTrustTier::TrustedFriend,
        );

        // LAN-only policy blocks WAN even for owner
        $lanOnly = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StreamView, CapabilityScope::Control],
        );
        self::assertTrue($lanOnly->authorize($owner, CapabilityScope::StreamView, ['network_scope' => NetworkScope::Lan])->allowed);
        self::assertFalse($lanOnly->authorize($owner, CapabilityScope::StreamView, ['network_scope' => NetworkScope::WanDirect])->allowed);
        self::assertFalse($lanOnly->authorize($owner, CapabilityScope::StreamView, ['network_scope' => NetworkScope::WanRelayed])->allowed);

        // WAN enabled but guest sharing disabled blocks guest/friend
        $wanNoGuests = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StreamView, CapabilityScope::InputGamepad, CapabilityScope::Control],
            wanEnabled: true,
            allowGuestSharing: false,
        );
        self::assertTrue($wanNoGuests->authorize($owner, CapabilityScope::StreamView, ['network_scope' => NetworkScope::WanDirect])->allowed);
        self::assertFalse($wanNoGuests->authorize($guest, CapabilityScope::StreamView, ['network_scope' => NetworkScope::WanDirect, 'now_unix' => 1500])->allowed);
        self::assertFalse($wanNoGuests->authorize($friend, CapabilityScope::StreamView, ['network_scope' => NetworkScope::WanRelayed])->allowed);

        // Full guest WAN policy enforces forbidden scopes, expiry, concurrency, and app allowlists
        $wanGuests = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::StreamView, CapabilityScope::InputGamepad, CapabilityScope::Control],
            wanEnabled: true,
            allowGuestSharing: true,
            maxConcurrentGuests: 1,
            maxWanBitrateKbps: 20_000,
            allowedGuestApplications: ['game-a', 'game-b'],
        );
        self::assertTrue($wanGuests->authorize($guest, CapabilityScope::StreamView, [
            'network_scope' => NetworkScope::WanDirect,
            'application_id' => 'game-a',
            'active_guest_count' => 1,
            'now_unix' => 1500,
        ])->allowed);
        self::assertFalse($wanGuests->authorize($guest, CapabilityScope::Control, [
            'network_scope' => NetworkScope::WanDirect,
            'now_unix' => 1500,
        ])->allowed);
        self::assertFalse($wanGuests->authorize($guest, CapabilityScope::StreamView, [
            'network_scope' => NetworkScope::WanDirect,
            'application_id' => 'game-b',
            'now_unix' => 1500,
        ])->allowed);
        self::assertFalse($wanGuests->authorize($guest, CapabilityScope::StreamView, [
            'network_scope' => NetworkScope::WanDirect,
            'application_id' => 'secret-app',
            'now_unix' => 1500,
        ])->allowed);
        self::assertFalse($wanGuests->authorize($guest, CapabilityScope::StreamView, [
            'network_scope' => NetworkScope::WanDirect,
            'active_guest_count' => 2,
            'now_unix' => 1500,
        ])->allowed);
        self::assertFalse($wanGuests->authorize($guest, CapabilityScope::StreamView, [
            'network_scope' => NetworkScope::WanDirect,
            'now_unix' => 2001,
        ])->allowed);
    }
}

