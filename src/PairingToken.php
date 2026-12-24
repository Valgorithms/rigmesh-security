<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

/**
 * Single-use, time-bounded pairing code for explicit out-of-band peer onboarding.
 */
final class PairingToken
{
    private const string ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
    private bool $consumed = false;

    public function __construct(
        public readonly string $code,
        public readonly int $expiresAtUnix,
    ) {
    }

    public static function generate(int $ttlSeconds = 300, ?int $nowUnix = null): self
    {
        $now = $nowUnix ?? time();
        $chars = '';
        $max = strlen(self::ALPHABET) - 1;
        for ($i = 0; $i < 16; $i++) {
            $chars .= self::ALPHABET[random_int(0, $max)];
        }
        $formatted = implode('-', str_split($chars, 4));

        return new self($formatted, $now + max(1, $ttlSeconds));
    }

    public static function normalize(string $input): string
    {
        return (string) preg_replace('/[^A-Z0-9]/', '', strtoupper($input));
    }

    public function verifyAndConsume(string $candidate, ?int $nowUnix = null): bool
    {
        $now = $nowUnix ?? time();
        if ($this->consumed || $now > $this->expiresAtUnix) {
            return false;
        }

        $expected = self::normalize($this->code);
        $actual = self::normalize($candidate);
        if (!hash_equals($expected, $actual)) {
            return false;
        }

        $this->consumed = true;

        return true;
    }

    public function isConsumed(): bool
    {
        return $this->consumed;
    }
}
