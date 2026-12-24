<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security\Tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Security\AuthRateLimiter;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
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
}
