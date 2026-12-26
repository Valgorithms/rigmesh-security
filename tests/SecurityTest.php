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
use Valgorithms\Rigmesh\Security\SecureSession;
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
        self::assertSame(512, SecureSession::REPLAY_WINDOW_SIZE);

        [$serverSession, $clientSession] = $this->createSessionPair(allowOutOfOrderWindow: true);

        $packets = [];
        for ($i = 1; $i <= 520; $i++) {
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
        $tamperedHigh = $packets[520];
        $tamperedHigh[strlen($tamperedHigh) - 1] = chr(ord($tamperedHigh[strlen($tamperedHigh) - 1]) ^ 0xFF);
        try {
            $serverSession->decrypt($tamperedHigh);
            self::fail('Expected AEAD failure for tampered packet.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('authentication', $e->getMessage());
        }

        // Packet 4 must still be accepted because tampered packet 520 never shifted window
        self::assertSame('frame-4', $serverSession->decrypt($packets[4]));

        // Advance to packet 517, then confirm packet 5 (diff = 512) is stale and packet 6 (diff = 511) is accepted
        self::assertSame('frame-517', $serverSession->decrypt($packets[517]));
        try {
            $serverSession->decrypt($packets[5]);
            self::fail('Expected stale packet outside 512-packet window to be rejected.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('window', $e->getMessage());
        }
        self::assertSame('frame-6', $serverSession->decrypt($packets[6]));
        self::assertSame('frame-520', $serverSession->decrypt($packets[520]));
    }

    public function testReplayWindowAcceptsOutOfOrderAndRejectsDuplicatesAcrossWordBoundaries(): void
    {
        [$serverSession, $clientSession] = $this->createSessionPair(allowOutOfOrderWindow: true);

        $packets = [];
        for ($i = 1; $i <= 512; $i++) {
            $packets[$i] = $clientSession->encrypt("p-{$i}");
        }

        // Anchor recvSeq at 512
        self::assertSame('p-512', $serverSession->decrypt($packets[512]));
        self::assertSame(512, $serverSession->recvSeq());

        // Out-of-order acceptance across 32-bit word boundaries and window edges
        foreach ([1, 31, 32, 63, 64, 128, 255, 511] as $diff) {
            $seq = 512 - $diff;
            self::assertSame("p-{$seq}", $serverSession->decrypt($packets[$seq]), "Expected diff={$diff} (seq={$seq}) to be accepted.");
            self::assertSame(512, $serverSession->recvSeq());
        }

        // Duplicate rejection at diff = 0 and across word boundaries
        foreach ([0, 31, 32, 64, 255, 511] as $diff) {
            $seq = 512 - $diff;
            try {
                $serverSession->decrypt($packets[$seq]);
                self::fail("Expected duplicate rejection for diff={$diff} (seq={$seq}).");
            } catch (RuntimeException $e) {
                self::assertStringContainsString('duplicate', $e->getMessage());
            }
        }
    }

    public function testReplayWindowRejectsStalePacketsBeyondWindow(): void
    {
        [$serverSession, $clientSession] = $this->createSessionPair(allowOutOfOrderWindow: true);

        $packets = [];
        for ($i = 1; $i <= 1001; $i++) {
            $packets[$i] = $clientSession->encrypt("s-{$i}");
        }

        self::assertSame('s-1001', $serverSession->decrypt($packets[1001]));

        // Stale rejection at diff = 512 and diff = 1000
        foreach ([512, 1000] as $diff) {
            $seq = 1001 - $diff;
            try {
                $serverSession->decrypt($packets[$seq]);
                self::fail("Expected stale rejection for diff={$diff} (seq={$seq}).");
            } catch (RuntimeException $e) {
                self::assertStringContainsString('window', $e->getMessage());
            }
        }

        // Boundary diff = 511 is still accepted, then rejected as duplicate
        self::assertSame('s-490', $serverSession->decrypt($packets[490]));
        try {
            $serverSession->decrypt($packets[490]);
            self::fail('Expected duplicate rejection for boundary seq=490.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('duplicate', $e->getMessage());
        }
    }

    public function testReplayWindowLargeForwardJumpsPreserveAndDropBitsAccurately(): void
    {
        $cases = [
            // shift = 31 (within word 0, crosses nothing; tests bit 0 -> bit 31)
            [
                'seen' => [1, 2, 3],
                'jumpTo' => 34, // shift = 31 from 3
                'expectDuplicate' => [1, 2, 3, 34],
                'expectAccepted' => [4, 33],
                'expectStale' => [],
            ],
            // shift = 32 (exact 1-word shift)
            [
                'seen' => [1, 2],
                'jumpTo' => 34, // shift = 32 from 2
                'expectDuplicate' => [1, 2, 34],
                'expectAccepted' => [3, 33],
                'expectStale' => [],
            ],
            // shift = 33 (word + bit carry crossing boundary)
            [
                'seen' => [31, 32, 33, 64, 65],
                'jumpTo' => 98, // shift = 33 from 65
                'expectDuplicate' => [31, 32, 33, 64, 65, 98],
                'expectAccepted' => [30, 34, 63, 66],
                'expectStale' => [],
            ],
            // shift = 64 (exact 2-word shift)
            [
                'seen' => [1, 33],
                'jumpTo' => 97, // shift = 64 from 33
                'expectDuplicate' => [1, 33, 97],
                'expectAccepted' => [32, 34, 96],
                'expectStale' => [],
            ],
            // shift = 511 (old diff=0 lands on exact bit 511; old diff=1 drops off to 512)
            [
                'seen' => [1, 2],
                'jumpTo' => 513, // shift = 511 from 2 -> seq=2 at diff=511, seq=1 at diff=512 (dropped)
                'expectDuplicate' => [2, 513],
                'expectAccepted' => [3, 512],
                'expectStale' => [1],
            ],
            // shift = 512 (clears entire previous window)
            [
                'seen' => [1, 2],
                'jumpTo' => 514, // shift = 512 from 2 -> seq=2 at diff=512 (dropped)
                'expectDuplicate' => [514],
                'expectAccepted' => [3, 513],
                'expectStale' => [1, 2],
            ],
            // shift = 1000 (large reset jump)
            [
                'seen' => [1],
                'jumpTo' => 1001, // shift = 1000 from 1
                'expectDuplicate' => [1001],
                'expectAccepted' => [490, 1000],
                'expectStale' => [1, 489],
            ],
        ];

        foreach ($cases as $case) {
            [$serverSession, $clientSession] = $this->createSessionPair(allowOutOfOrderWindow: true);
            $maxSeq = $case['jumpTo'];
            $packets = [];
            for ($i = 1; $i <= $maxSeq; $i++) {
                $packets[$i] = $clientSession->encrypt("j-{$i}");
            }

            foreach ($case['seen'] as $seq) {
                self::assertSame("j-{$seq}", $serverSession->decrypt($packets[$seq]));
            }
            self::assertSame("j-{$maxSeq}", $serverSession->decrypt($packets[$maxSeq]));

            foreach ($case['expectDuplicate'] as $seq) {
                try {
                    $serverSession->decrypt($packets[$seq]);
                    self::fail("Expected duplicate rejection for seq={$seq} after jumpTo={$maxSeq}.");
                } catch (RuntimeException $e) {
                    self::assertStringContainsString('duplicate', $e->getMessage());
                }
            }

            foreach ($case['expectStale'] as $seq) {
                try {
                    $serverSession->decrypt($packets[$seq]);
                    self::fail("Expected stale rejection for seq={$seq} after jumpTo={$maxSeq}.");
                } catch (RuntimeException $e) {
                    self::assertStringContainsString('window', $e->getMessage());
                }
            }

            foreach ($case['expectAccepted'] as $seq) {
                self::assertSame("j-{$seq}", $serverSession->decrypt($packets[$seq]), "Expected acceptance for seq={$seq} after jumpTo={$maxSeq}.");
            }
        }
    }

    public function testReplayWindowBitCarryPreservesExactEdgeAcrossConsecutiveShifts(): void
    {
        [$serverSession, $clientSession] = $this->createSessionPair(allowOutOfOrderWindow: true);

        $packets = [];
        for ($i = 1; $i <= 560; $i++) {
            $packets[$i] = $clientSession->encrypt("c-{$i}");
        }

        // Seed packet 1, then step across word boundaries by 31, 1, 32, 447 (total shift = 511 -> seq=512)
        self::assertSame('c-1', $serverSession->decrypt($packets[1]));
        self::assertSame('c-32', $serverSession->decrypt($packets[32]));   // shift 31
        self::assertSame('c-33', $serverSession->decrypt($packets[33]));   // shift 1
        self::assertSame('c-65', $serverSession->decrypt($packets[65]));   // shift 32
        self::assertSame('c-512', $serverSession->decrypt($packets[512])); // shift 447

        // Packet 1 is now at exact diff=511 and must still be recognized as duplicate
        try {
            $serverSession->decrypt($packets[1]);
            self::fail('Expected duplicate rejection for seq=1 at exact diff=511.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('duplicate', $e->getMessage());
        }

        // Shifting by 1 more (to 513) drops seq=1 to diff=512 (stale) while keeping seq=32 (diff=481) seen
        self::assertSame('c-513', $serverSession->decrypt($packets[513]));
        try {
            $serverSession->decrypt($packets[1]);
            self::fail('Expected stale rejection for seq=1 after shifting to 513.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('window', $e->getMessage());
        }
        try {
            $serverSession->decrypt($packets[32]);
            self::fail('Expected duplicate rejection for seq=32 at diff=481.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('duplicate', $e->getMessage());
        }
    }

    public function testFailedAeadTagDoesNotAdvanceRecvSeqOrSetReplayBit(): void
    {
        [$serverSession, $clientSession] = $this->createSessionPair(allowOutOfOrderWindow: true);

        $packets = [];
        for ($i = 1; $i <= 600; $i++) {
            $packets[$i] = $clientSession->encrypt("t-{$i}");
        }

        // Tampered initial packet must not advance recvSeq from 0
        $tamperedInitial = $packets[50];
        $tamperedInitial[strlen($tamperedInitial) - 1] = chr(ord($tamperedInitial[strlen($tamperedInitial) - 1]) ^ 0xFF);
        try {
            $serverSession->decrypt($tamperedInitial);
            self::fail('Expected AEAD failure for tampered initial packet.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('authentication', $e->getMessage());
        }
        self::assertSame(0, $serverSession->recvSeq());

        // Legitimate packet 100 anchors recvSeq at 100
        self::assertSame('t-100', $serverSession->decrypt($packets[100]));
        self::assertSame(100, $serverSession->recvSeq());

        // Tampered in-window unseen packet 50 must not set its replay bit
        try {
            $serverSession->decrypt($tamperedInitial);
            self::fail('Expected AEAD failure for tampered in-window packet.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('authentication', $e->getMessage());
        }
        self::assertSame(100, $serverSession->recvSeq());
        self::assertSame('t-50', $serverSession->decrypt($packets[50]));

        // Tampered high-sequence packet 600 must not shift window or advance recvSeq
        $tamperedHigh = $packets[600];
        $tamperedHigh[strlen($tamperedHigh) - 1] = chr(ord($tamperedHigh[strlen($tamperedHigh) - 1]) ^ 0xFF);
        try {
            $serverSession->decrypt($tamperedHigh);
            self::fail('Expected AEAD failure for tampered high-sequence packet.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('authentication', $e->getMessage());
        }
        self::assertSame(100, $serverSession->recvSeq());
        self::assertSame('t-600', $serverSession->decrypt($packets[600]));
        self::assertSame(600, $serverSession->recvSeq());
    }

    public function testStrictSequentialModeRemainsUnchanged(): void
    {
        [$serverSession, $clientSession] = $this->createSessionPair(allowOutOfOrderWindow: false);

        $p1 = $clientSession->encrypt('seq-1');
        $p2 = $clientSession->encrypt('seq-2');
        $p3 = $clientSession->encrypt('seq-3');

        self::assertSame('seq-2', $serverSession->decrypt($p2));
        self::assertSame(2, $serverSession->recvSeq());

        try {
            $serverSession->decrypt($p1);
            self::fail('Expected strict sequential rejection for out-of-order packet.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('out-of-order', $e->getMessage());
        }

        try {
            $serverSession->decrypt($p2);
            self::fail('Expected strict sequential rejection for duplicate packet.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('Replay', $e->getMessage());
        }

        self::assertSame('seq-3', $serverSession->decrypt($p3));
        self::assertSame(3, $serverSession->recvSeq());
    }

    /**
     * @return array{0: SecureSession, 1: SecureSession}
     */
    private function createSessionPair(bool $allowOutOfOrderWindow): array
    {
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'client', [CapabilityScope::StreamView]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::StreamView]);

        $serverHs = new SessionHandshake($serverId, $serverTrust, isServer: true);
        $clientHs = new SessionHandshake($clientId, $clientTrust, isServer: false);

        return [
            $serverHs->complete($clientHs->createHello(), allowOutOfOrderWindow: $allowOutOfOrderWindow),
            $clientHs->complete($serverHs->createHello(), allowOutOfOrderWindow: $allowOutOfOrderWindow),
        ];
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

