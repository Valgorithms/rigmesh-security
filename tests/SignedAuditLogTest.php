<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security\Tests;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\Audit\SignedAuditLog;
use Valgorithms\Rigmesh\Security\DeviceIdentity;

final class SignedAuditLogTest extends TestCase
{
    /** @var list<string> */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            $this->removeDir($dir);
        }
        $this->tempDirs = [];
    }

    public function testValidMultiEntryChainAndReloadContinueAppending(): void
    {
        $dir = $this->createTempDir();
        $path = $dir . DIRECTORY_SEPARATOR . 'audit.jsonl';
        $identity = DeviceIdentity::generate();
        $pubB64 = base64_encode($identity->publicKey);

        $log = new SignedAuditLog($path, $identity);
        $e1 = $log->append('peer_actor_a', 'guest.invite', 'stream_view', 'allow', ['duration_seconds' => 600, 'fps' => 60], 1700000001);
        $e2 = $log->append('peer_actor_b', 'guest.clamp', 'stream_view', 'clamp', ['ratio' => 1.0, 'items' => ['z', 'a']], 1700000002);

        self::assertSame(SignedAuditLog::SCHEMA, $e1['schema']);
        self::assertSame(1, $e1['seq']);
        self::assertSame(SignedAuditLog::GENESIS_HASH, $e1['prev_hash']);
        self::assertSame($identity->peerId, $e1['signer_peer_id']);
        self::assertSame($pubB64, $e1['public_key_b64']);
        self::assertSame(2, $e2['seq']);
        self::assertSame($e1['entry_hash'], $e2['prev_hash']);

        // Reload new instance and continue the same hash chain.
        $reloaded = new SignedAuditLog($path, $identity);
        $e3 = $reloaded->append('peer_actor_a', 'guest.kick', 'stream_view', 'allow', [], 1700000003);
        self::assertSame(3, $e3['seq']);
        self::assertSame($e2['entry_hash'], $e3['prev_hash']);

        $result = SignedAuditLog::verify($path, $pubB64);
        self::assertTrue($result['ok']);
        self::assertSame(3, $result['entries_verified']);
        self::assertSame($e3['entry_hash'], $result['head_hash']);
        self::assertArrayNotHasKey('error', $result);
    }

    public function testSingleByteTamperIsDetected(): void
    {
        $dir = $this->createTempDir();
        $path = $dir . DIRECTORY_SEPARATOR . 'audit.jsonl';
        $identity = DeviceIdentity::generate();
        $log = new SignedAuditLog($path, $identity);

        $log->append('peer_alpha', 'stream.start', 'stream_view', 'allow', ['fps' => 60], 1700000010);
        $log->append('peer_alpha', 'stream.stop', 'stream_view', 'allow', ['fps' => 60], 1700000011);

        $raw = (string) file_get_contents($path);
        $tampered = str_replace('"stream.stop"', '"stream.stor"', $raw);
        self::assertNotSame($raw, $tampered);
        file_put_contents($path, $tampered);

        $result = SignedAuditLog::verify($path, base64_encode($identity->publicKey));
        self::assertFalse($result['ok']);
        self::assertSame(1, $result['entries_verified']);
        self::assertSame(2, $result['failed_seq']);
        self::assertArrayHasKey('error', $result);
    }

    public function testSignatureTamperIsDetected(): void
    {
        $dir = $this->createTempDir();
        $path = $dir . DIRECTORY_SEPARATOR . 'audit.jsonl';
        $identity = DeviceIdentity::generate();
        $log = new SignedAuditLog($path, $identity);

        $entry = $log->append('peer_alpha', 'stream.start', 'stream_view', 'allow', [], 1700000010);
        $sig = $entry['signature_b64'];
        $flipped = ($sig[0] === 'A' ? 'B' : 'A') . substr($sig, 1);

        $raw = (string) file_get_contents($path);
        file_put_contents($path, str_replace($sig, $flipped, $raw));

        $result = SignedAuditLog::verify($path, base64_encode($identity->publicKey));
        self::assertFalse($result['ok']);
        self::assertSame(0, $result['entries_verified']);
        self::assertSame(1, $result['failed_seq']);
    }

    public function testDeletedAndReorderedAndInsertedLinesAreDetected(): void
    {
        $dir = $this->createTempDir();
        $path = $dir . DIRECTORY_SEPARATOR . 'audit.jsonl';
        $identity = DeviceIdentity::generate();
        $pubB64 = base64_encode($identity->publicKey);
        $log = new SignedAuditLog($path, $identity);

        $log->append('peer_a', 'op.one', 'observe', 'allow', [], 1700000001);
        $log->append('peer_a', 'op.two', 'observe', 'allow', [], 1700000002);
        $log->append('peer_a', 'op.three', 'observe', 'allow', [], 1700000003);

        $lines = array_values(array_filter(
            preg_split('/\r?\n/', (string) file_get_contents($path)) ?: [],
            static fn (string $l): bool => $l !== ''
        ));
        self::assertCount(3, $lines);

        // Deleted middle line
        $deletedPath = $dir . DIRECTORY_SEPARATOR . 'deleted.jsonl';
        file_put_contents($deletedPath, $lines[0] . "\n" . $lines[2] . "\n");
        $deletedRes = SignedAuditLog::verify($deletedPath, $pubB64);
        self::assertFalse($deletedRes['ok']);
        self::assertSame(1, $deletedRes['entries_verified']);

        // Reordered lines
        $reorderedPath = $dir . DIRECTORY_SEPARATOR . 'reordered.jsonl';
        file_put_contents($reorderedPath, $lines[0] . "\n" . $lines[2] . "\n" . $lines[1] . "\n");
        $reorderedRes = SignedAuditLog::verify($reorderedPath, $pubB64);
        self::assertFalse($reorderedRes['ok']);
        self::assertSame(1, $reorderedRes['entries_verified']);

        // Inserted forged line (freshly signed entry spliced in)
        $roguePath = $dir . DIRECTORY_SEPARATOR . 'rogue.jsonl';
        $rogueLog = new SignedAuditLog($roguePath, DeviceIdentity::generate());
        $rogueEntry = $rogueLog->append('peer_rogue', 'op.fake', 'observe', 'allow', [], 1700000002);
        $rogueLine = (string) json_encode($rogueEntry, JSON_THROW_ON_ERROR);
        $insertedPath = $dir . DIRECTORY_SEPARATOR . 'inserted.jsonl';
        file_put_contents($insertedPath, $lines[0] . "\n" . $rogueLine . "\n" . $lines[1] . "\n" . $lines[2] . "\n");
        $insertedRes = SignedAuditLog::verify($insertedPath, $pubB64);
        self::assertFalse($insertedRes['ok']);
        self::assertSame(1, $insertedRes['entries_verified']);
    }

    public function testWrongKeyIsRejected(): void
    {
        $dir = $this->createTempDir();
        $path = $dir . DIRECTORY_SEPARATOR . 'audit.jsonl';
        $signer = DeviceIdentity::generate();
        $other = DeviceIdentity::generate();

        $log = new SignedAuditLog($path, $signer);
        $log->append('peer_alpha', 'op.auth', 'observe', 'allow', [], 1700000100);

        $result = SignedAuditLog::verify($path, base64_encode($other->publicKey));
        self::assertFalse($result['ok']);
        self::assertSame(0, $result['entries_verified']);
        self::assertSame(1, $result['failed_seq']);
        self::assertStringContainsString('public key', (string) ($result['error'] ?? ''));
    }

    public function testMetadataAndFieldsRedactSecretsTokensPathsAndIps(): void
    {
        $dir = $this->createTempDir();
        $path = $dir . DIRECTORY_SEPARATOR . 'audit.jsonl';
        $identity = DeviceIdentity::generate();
        $log = new SignedAuditLog($path, $identity);

        $fakeSecret = 'synthetic_secret_val_9988';
        $fakeToken = 'synthetic_token_val_7766';
        $fakePassword = 'synthetic_password_val_5544';
        $fakeBearer = 'synthetic_bearer_val_3322';
        $fakeJwt = 'eyJsyntheticHdr12.eyJsyntheticPay34.syntheticSig56';
        $fakePosixPath = '/home/fakeuser/private/id.json';
        $fakeOptPath = '/opt/rigmesh/private.cfg';
        $fakeWinPath = 'C:\\Users\\fakeuser\\AppData\\secret.dat';
        $fakeIpv4 = '203.0.113.42';
        $fakeIpv6 = '2001:db8::1';
        $fakeLoopback6 = '::1';

        $entry = $log->append(
            'peer_guest_1',
            'guest.session',
            'stream_view',
            'allow',
            [
                'safe_label' => 'demo-game',
                'fps' => 60,
                'secret' => $fakeSecret,
                'apiToken' => $fakeToken,
                'password' => $fakePassword,
                'file_path' => $fakePosixPath,
                'client_ip' => $fakeIpv4,
                'remoteAddr' => $fakeIpv6,
                'note' => "auth Bearer {$fakeBearer} jwt={$fakeJwt} from {$fakeIpv4} and {$fakeIpv6}. loopback {$fakeLoopback6} reading {$fakeOptPath} and {$fakeWinPath} token={$fakeToken}",
                'nested' => [
                    'homeDir' => $fakePosixPath,
                    'detail' => "inline secret={$fakeSecret} url=https://fakeu:fakep@example.invalid/x",
                    'list_values' => [$fakeIpv4, $fakePosixPath, 'ok-value'],
                ],
            ],
            1700000200,
        );

        $raw = (string) file_get_contents($path);

        foreach ([
            $fakeSecret,
            $fakeToken,
            $fakePassword,
            $fakeBearer,
            $fakeJwt,
            $fakePosixPath,
            $fakeOptPath,
            'fakeuser',
            'secret.dat',
            $fakeIpv4,
            $fakeIpv6,
            $fakeLoopback6,
            'fakeu:fakep',
        ] as $forbidden) {
            self::assertStringNotContainsString($forbidden, $raw);
        }

        self::assertSame('demo-game', $entry['metadata']['safe_label']);
        self::assertSame(60, $entry['metadata']['fps']);
        self::assertSame(PrivacySanitizer::REDACTED, $entry['metadata']['secret']);
        self::assertSame(PrivacySanitizer::REDACTED, $entry['metadata']['apiToken']);
        self::assertSame(PrivacySanitizer::REDACTED, $entry['metadata']['password']);
        self::assertSame(PrivacySanitizer::REDACTED, $entry['metadata']['file_path']);
        self::assertSame(PrivacySanitizer::REDACTED, $entry['metadata']['client_ip']);
        self::assertSame(PrivacySanitizer::REDACTED, $entry['metadata']['remoteAddr']);
        self::assertStringNotContainsString(':1', (string) $entry['metadata']['note']);
        self::assertStringContainsString('[REDACTED_IP].', (string) $entry['metadata']['note']);
        self::assertSame('ok-value', $entry['metadata']['nested']['list_values'][2]);

        $verify = SignedAuditLog::verify($path, base64_encode($identity->publicKey));
        self::assertTrue($verify['ok']);
        self::assertSame(1, $verify['entries_verified']);
    }

    public function testCrlfJsonlVerifiesAndContinuesAppending(): void
    {
        $dir = $this->createTempDir();
        $path = $dir . DIRECTORY_SEPARATOR . 'audit_crlf.jsonl';
        $identity = DeviceIdentity::generate();
        $pubB64 = base64_encode($identity->publicKey);

        $log = new SignedAuditLog($path, $identity);
        $log->append('peer_a', 'op.one', 'observe', 'allow', ['k' => 'v1'], 1700000301);
        $log->append('peer_b', 'op.two', 'observe', 'allow', ['k' => 'v2'], 1700000302);

        $lf = (string) file_get_contents($path);
        $crlf = str_replace("\n", "\r\n", $lf);
        file_put_contents($path, $crlf);

        $res = SignedAuditLog::verify($path, $pubB64);
        self::assertTrue($res['ok']);
        self::assertSame(2, $res['entries_verified']);

        // Append a third entry on top of CRLF file and re-verify mixed LF/CRLF.
        $e3 = $log->append('peer_c', 'op.three', 'observe', 'allow', [], 1700000303);
        self::assertSame(3, $e3['seq']);

        $res2 = SignedAuditLog::verify($path, $pubB64);
        self::assertTrue($res2['ok']);
        self::assertSame(3, $res2['entries_verified']);
        self::assertSame($e3['entry_hash'], $res2['head_hash']);
    }

    public function testSymlinkTargetIsRefusedOnConstructAppendAndVerify(): void
    {
        if (!function_exists('symlink')) {
            self::markTestSkipped('symlink() is unavailable on this platform.');
        }

        $dir = $this->createTempDir();
        $target = $dir . DIRECTORY_SEPARATOR . 'real.jsonl';
        $link = $dir . DIRECTORY_SEPARATOR . 'link.jsonl';
        file_put_contents($target, '');

        if (!@symlink($target, $link)) {
            self::markTestSkipped('Creating symlinks is not permitted in this environment.');
        }

        $identity = DeviceIdentity::generate();

        $verifyRes = SignedAuditLog::verify($link);
        self::assertFalse($verifyRes['ok']);
        self::assertStringContainsString('symlink', (string) ($verifyRes['error'] ?? ''));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('symlink');
        new SignedAuditLog($link, $identity);
    }

    public function testSymlinkSwappedBeforeAppendIsRefused(): void
    {
        if (!function_exists('symlink')) {
            self::markTestSkipped('symlink() is unavailable on this platform.');
        }

        $dir = $this->createTempDir();
        $target = $dir . DIRECTORY_SEPARATOR . 'real.jsonl';
        $link = $dir . DIRECTORY_SEPARATOR . 'audit.jsonl';
        file_put_contents($target, '');

        $identity = DeviceIdentity::generate();
        $log = new SignedAuditLog($link, $identity);

        if (!@symlink($target, $link)) {
            self::markTestSkipped('Creating symlinks is not permitted in this environment.');
        }

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('symlink');
        $log->append('peer_a', 'op.one', 'observe', 'allow', [], 1700000400);
    }

    private function createTempDir(): string
    {
        $dir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'rigmesh-audit-test-' . bin2hex(random_bytes(6));
        if (!mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException('Failed to create temp directory.');
        }
        $this->tempDirs[] = $dir;

        return $dir;
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $full = $dir . DIRECTORY_SEPARATOR . $item;
                if (is_link($full) || !is_dir($full)) {
                    @unlink($full);
                } else {
                    $this->removeDir($full);
                }
            }
        }
        @rmdir($dir);
    }
}
