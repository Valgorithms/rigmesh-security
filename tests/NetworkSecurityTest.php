<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security\Tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\CipherSuite;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\GuestSessionManager;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\SharePolicy;
use Valgorithms\Rigmesh\Security\TrustStore;

final class NetworkSecurityTest extends TestCase
{
    public function testAllSupportedCipherSuitesRoundTripReplayAndRekey(): void
    {
        $a = DeviceIdentity::generate();
        $b = DeviceIdentity::generate();
        $trustA = new TrustStore();
        $trustA->trust($b->publicKey, 'peer-b', [CapabilityScope::NetInternetProxy]);
        $trustB = new TrustStore();
        $trustB->trust($a->publicKey, 'peer-a', [CapabilityScope::NetInternetProxy]);

        $supported = SecureSession::supportedCipherSuites();
        self::assertContains(CipherSuite::XChaCha20Poly1305, $supported);

        foreach ($supported as $suite) {
            $serverHs = new SessionHandshake($a, $trustA, isServer: true, preferredCiphers: [$suite], paddingBucketBytes: 256);
            $clientHs = new SessionHandshake($b, $trustB, isServer: false, preferredCiphers: [$suite], paddingBucketBytes: 0);

            $serverSession = $serverHs->complete($clientHs->createHello());
            $clientSession = $clientHs->complete($serverHs->createHello());

            self::assertSame($suite, $serverSession->cipherSuite);
            self::assertSame($suite, $clientSession->cipherSuite);
            self::assertSame(256, $serverSession->paddingBucketBytes);
            self::assertSame(256, $clientSession->paddingBucketBytes);

            $shortCipher = $clientSession->encrypt('hi');
            $mediumCipher = $clientSession->encrypt(str_repeat('A', 120));
            // Both fit inside a single 256-byte bucket, so wire lengths match (traffic-analysis padding).
            self::assertSame(strlen($shortCipher), strlen($mediumCipher));
            self::assertSame('hi', $serverSession->decrypt($shortCipher));
            self::assertSame(str_repeat('A', 120), $serverSession->decrypt($mediumCipher));

            // Replay fails.
            try {
                $serverSession->decrypt($shortCipher);
                self::fail("Expected replay rejection for {$suite->value}");
            } catch (RuntimeException $e) {
                self::assertStringContainsString('Replay', $e->getMessage());
            }

            // Rekey derives independent epoch keys.
            $nextServer = $serverSession->rekey(1);
            $nextClient = $clientSession->rekey(1);
            $rekeyed = $nextClient->encrypt('after-rekey');
            self::assertSame('after-rekey', $nextServer->decrypt($rekeyed));

            // Old session cannot decrypt new-epoch ciphertext.
            try {
                $serverSession->decrypt($rekeyed);
                self::fail("Expected old epoch key rejection for {$suite->value}");
            } catch (RuntimeException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
    }

    public function testHandshakeV2NegotiationDowngradeProtectionAndV1Compat(): void
    {
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'client', [CapabilityScope::NetTunnelLoopback]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::NetTunnelLoopback]);

        // Tampering with V2 cipher list must fail Ed25519 signature verification.
        $serverHs = new SessionHandshake(
            $serverId,
            $serverTrust,
            isServer: true,
            preferredCiphers: SecureSession::supportedCipherSuites(),
            paddingBucketBytes: 512,
        );
        $clientHs = new SessionHandshake(
            $clientId,
            $clientTrust,
            isServer: false,
            preferredCiphers: SecureSession::supportedCipherSuites(),
        );
        $tamperedHello = $clientHs->createHello();
        $tamperedHello['ciphers'] = [CipherSuite::XChaCha20Poly1305->value];
        $tamperedHello['padding_bucket'] = 0;

        try {
            $serverHs->complete($tamperedHello);
            self::fail('Expected handshake downgrade tamper rejection.');
        } catch (RuntimeException $e) {
            self::assertStringContainsString('signature', strtolower($e->getMessage()));
        }

        // Legacy V1 client talking to V2 server falls back cleanly to XChaCha20-Poly1305, padding 0.
        $v2Server = new SessionHandshake(
            $serverId,
            $serverTrust,
            isServer: true,
            preferredCiphers: [CipherSuite::XChaCha20Poly1305],
            paddingBucketBytes: 256,
        );
        $v1Client = new SessionHandshake($clientId, $clientTrust, isServer: false);

        $sSess = $v2Server->complete($v1Client->createHello());
        $cSess = $v1Client->complete($v2Server->createHello());
        self::assertSame(CipherSuite::XChaCha20Poly1305, $sSess->cipherSuite);
        self::assertSame(CipherSuite::XChaCha20Poly1305, $cSess->cipherSuite);
        self::assertSame(0, $sSess->paddingBucketBytes);
        self::assertSame(0, $cSess->paddingBucketBytes);
        self::assertSame('compat-ok', $sSess->decrypt($cSess->encrypt('compat-ok')));
    }

    public function testGuestSessionForbidsAllNetworkScopes(): void
    {
        $mgr = new GuestSessionManager();
        $grant = $mgr->issueInvite(
            trustTier: PeerTrustTier::TimeBoxedGuest,
            requestedScopes: [
                CapabilityScope::StreamView,
                CapabilityScope::NetObserve,
                CapabilityScope::NetTunnelLoopback,
                CapabilityScope::NetLanForward,
                CapabilityScope::NetInternetProxy,
                CapabilityScope::NetVpnExit,
            ],
        );

        self::assertSame([CapabilityScope::StreamView], $grant->grantedScopes);
    }

    public function testSharePolicyEnforcesNetworkScopesSsrfBatteryMeteredAndCaps(): void
    {
        $peerId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $peer = $trust->trust($peerId->publicKey, 'laptop', [
            CapabilityScope::NetObserve,
            CapabilityScope::NetTunnelLoopback,
            CapabilityScope::NetLanForward,
            CapabilityScope::NetInternetProxy,
            CapabilityScope::NetVpnExit,
        ]);

        // Default closed even when networkEnabled=true and scopes enabled.
        $closedNet = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [
                CapabilityScope::NetTunnelLoopback,
                CapabilityScope::NetLanForward,
                CapabilityScope::NetInternetProxy,
                CapabilityScope::NetVpnExit,
            ],
        );
        self::assertFalse($closedNet->authorize($peer, CapabilityScope::NetTunnelLoopback, ['target_port' => 8080])->allowed);
        self::assertFalse($closedNet->authorize($peer, CapabilityScope::NetLanForward, ['lan_target_matched' => true])->allowed);
        self::assertFalse($closedNet->authorize($peer, CapabilityScope::NetInternetProxy, ['target_port' => 443])->allowed);
        self::assertFalse($closedNet->authorize($peer, CapabilityScope::NetVpnExit)->allowed);

        // Explicitly configured host policy.
        $policy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [
                CapabilityScope::NetObserve,
                CapabilityScope::NetTunnelLoopback,
                CapabilityScope::NetLanForward,
                CapabilityScope::NetInternetProxy,
                CapabilityScope::NetVpnExit,
            ],
            wanEnabled: true,
            allowedTunnelPorts: [8080],
            allowedLanTargets: ['192.168.1.50:9100'],
            allowInternetProxy: true,
            allowProxyOnBattery: false,
            allowProxyOnMetered: false,
            maxConcurrentNetStreams: 4,
            allowedProxyPorts: [80, 443],
            allowVpnExit: false,
        );

        // Loopback tunnel allowlist.
        self::assertTrue($policy->authorize($peer, CapabilityScope::NetTunnelLoopback, ['target_port' => 8080, 'network_scope' => NetworkScope::WanDirect])->allowed);
        self::assertFalse($policy->authorize($peer, CapabilityScope::NetTunnelLoopback, ['target_port' => 9090])->allowed);

        // LAN forward requires explicit match (missing lan_target_matched fails closed).
        self::assertTrue($policy->authorize($peer, CapabilityScope::NetLanForward, ['lan_target_matched' => true])->allowed);
        self::assertFalse($policy->authorize($peer, CapabilityScope::NetLanForward, ['lan_target_matched' => false])->allowed);
        self::assertFalse($policy->authorize($peer, CapabilityScope::NetLanForward)->allowed);

        // VPN exit enforces minBatteryPercent floor even when allowProxyOnBattery=true.
        $vpnPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetVpnExit],
            minBatteryPercent: 40,
            allowProxyOnBattery: true,
            allowVpnExit: true,
        );
        self::assertTrue($vpnPolicy->authorize($peer, CapabilityScope::NetVpnExit, ['on_battery' => true, 'battery_percent' => 50])->allowed);
        self::assertFalse($vpnPolicy->authorize($peer, CapabilityScope::NetVpnExit, ['on_battery' => true, 'battery_percent' => 25])->allowed);

        // Internet proxy: allowed on public port 443, blocked on non-public IP (SSRF), non-allowlisted port, battery, metered, or stream cap.
        self::assertTrue($policy->authorize($peer, CapabilityScope::NetInternetProxy, ['target_port' => 443, 'target_is_non_public' => false, 'active_net_streams' => 2])->allowed);
        self::assertFalse($policy->authorize($peer, CapabilityScope::NetInternetProxy, ['target_port' => 443, 'target_is_non_public' => true])->allowed);
        self::assertFalse($policy->authorize($peer, CapabilityScope::NetInternetProxy, ['target_port' => 22, 'target_is_non_public' => false])->allowed);
        self::assertFalse($policy->authorize($peer, CapabilityScope::NetInternetProxy, ['target_port' => 443, 'on_battery' => true])->allowed);
        self::assertFalse($policy->authorize($peer, CapabilityScope::NetInternetProxy, ['target_port' => 443, 'on_metered_network' => true])->allowed);
        self::assertFalse($policy->authorize($peer, CapabilityScope::NetInternetProxy, ['target_port' => 443, 'active_net_streams' => 4])->allowed);

        // Emergency stop immediately blocks everything.
        $policy->triggerEmergencyStop();
        self::assertFalse($policy->authorize($peer, CapabilityScope::NetInternetProxy, ['target_port' => 443])->allowed);
    }

    public function testSharePolicyAllowsBluetoothShortRangeScopeWhileFailingClosedByDefault(): void
    {
        $peerId = DeviceIdentity::generate();
        $trust = new TrustStore();
        $peer = $trust->trust($peerId->publicKey, 'bt-peer', [
            CapabilityScope::NetObserve,
            CapabilityScope::NetTunnelLoopback,
        ]);

        // Default-closed SharePolicy denies Bluetooth scope when network sharing is off.
        $defaultClosed = SharePolicy::localOnly();
        self::assertFalse(
            $defaultClosed->authorize($peer, CapabilityScope::NetTunnelLoopback, [
                'target_port' => 8080,
                'network_scope' => NetworkScope::Bluetooth,
            ])->allowed
        );

        // Short-range Bluetooth scope works without wanEnabled=true, while WAN stays denied.
        $btPolicy = new SharePolicy(
            networkEnabled: true,
            enabledScopes: [CapabilityScope::NetObserve, CapabilityScope::NetTunnelLoopback],
            wanEnabled: false,
            allowedTunnelPorts: [8080],
        );
        self::assertTrue(
            $btPolicy->authorize($peer, CapabilityScope::NetTunnelLoopback, [
                'target_port' => 8080,
                'network_scope' => NetworkScope::Bluetooth,
            ])->allowed
        );
        self::assertFalse(
            $btPolicy->authorize($peer, CapabilityScope::NetTunnelLoopback, [
                'target_port' => 9090,
                'network_scope' => NetworkScope::Bluetooth,
            ])->allowed
        );
        self::assertFalse(
            $btPolicy->authorize($peer, CapabilityScope::NetTunnelLoopback, [
                'target_port' => 8080,
                'network_scope' => NetworkScope::WanDirect,
            ])->allowed
        );

        $btPolicy->triggerEmergencyStop();
        self::assertFalse(
            $btPolicy->authorize($peer, CapabilityScope::NetTunnelLoopback, [
                'target_port' => 8080,
                'network_scope' => NetworkScope::Bluetooth,
            ])->allowed
        );
    }
}
