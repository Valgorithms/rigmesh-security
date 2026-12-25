<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Security\Policy\GuestQuotaEnforcer;
use Valgorithms\Rigmesh\Security\Policy\GuestQuotaPolicy;

final class GuestQuotaPolicyTest extends TestCase
{
    public function testDefaultsAndValidation(): void
    {
        $policy = new GuestQuotaPolicy();
        self::assertSame(60, $policy->maxFps);
        self::assertSame(20_000, $policy->maxBitrateKbps);
        self::assertSame(3_600, $policy->maxSessionSeconds);
        self::assertSame(4_096, $policy->maxMemoryMb);
        self::assertSame(75.0, $policy->maxCpuPercent);
        self::assertTrue($policy->virtualDisplayOnly);
        self::assertSame(120, $policy->maxOpsPerMinute);
        self::assertFalse($policy->denyOnExceed);

        $this->expectException(InvalidArgumentException::class);
        new GuestQuotaPolicy(maxCpuPercent: 105.0);
    }

    public function testAllowWithinCaps(): void
    {
        $enforcer = new GuestQuotaEnforcer(new GuestQuotaPolicy());

        $decision = $enforcer->evaluate('guest_peer_1', [
            'fps' => 30,
            'bitrate_kbps' => 12_000,
            'memory_mb' => 2_048,
            'cpu_percent' => 40.0,
            'session_started_at_unix' => 1_000,
            'virtual_display' => true,
            'display_mode' => 'virtual',
        ], nowUnix: 1_120.0);

        self::assertTrue($decision['allowed']);
        self::assertSame('allow', $decision['action']);
        self::assertSame([], $decision['reasons']);
        self::assertSame(30, $decision['effective']['fps']);
        self::assertSame(12_000, $decision['effective']['bitrate_kbps']);
        self::assertSame(2_048, $decision['effective']['memory_mb']);
        self::assertSame(40.0, $decision['effective']['cpu_percent']);
        self::assertTrue($decision['effective']['virtual_display']);
        self::assertSame(3_480, $decision['effective']['session_remaining_seconds']);
        self::assertSame(1, $decision['effective']['ops_in_window']);
        self::assertSame(120, $decision['effective']['max_ops_per_minute']);
    }

    public function testClampsFpsBitrateMemoryAndCpuDownToPolicyCaps(): void
    {
        $policy = new GuestQuotaPolicy(
            maxFps: 60,
            maxBitrateKbps: 20_000,
            maxMemoryMb: 4_096,
            maxCpuPercent: 75.0,
        );
        $enforcer = new GuestQuotaEnforcer($policy);

        $decision = $enforcer->evaluate('guest_peer_2', [
            'fps' => 144,
            'bitrate_kbps' => 45_000,
            'memory_mb' => 8_192,
            'cpu_percent' => 95.5,
        ], nowUnix: 1_000.0);

        self::assertTrue($decision['allowed']);
        self::assertSame('clamp', $decision['action']);
        self::assertCount(4, $decision['reasons']);
        self::assertSame(60, $decision['effective']['fps']);
        self::assertSame(20_000, $decision['effective']['bitrate_kbps']);
        self::assertSame(4_096, $decision['effective']['memory_mb']);
        self::assertSame(75.0, $decision['effective']['cpu_percent']);
    }

    public function testDeniesWhenDenyOnExceedIsEnabled(): void
    {
        $policy = new GuestQuotaPolicy(maxFps: 60, maxBitrateKbps: 15_000, denyOnExceed: true);
        $enforcer = new GuestQuotaEnforcer($policy);

        $decision = $enforcer->evaluate('guest_peer_strict', [
            'fps' => 120,
            'bitrate_kbps' => 10_000,
        ], nowUnix: 1_000.0);

        self::assertFalse($decision['allowed']);
        self::assertSame('deny', $decision['action']);
        self::assertNotEmpty($decision['reasons']);
        self::assertSame(0, $decision['effective']['fps']);
        self::assertSame(0, $decision['effective']['bitrate_kbps']);
        self::assertSame(0, $decision['effective']['memory_mb']);
        self::assertSame(0.0, $decision['effective']['cpu_percent']);

        // Per-call denyOnExceed override also denies on clamp-mode policy.
        $clampEnforcer = new GuestQuotaEnforcer(new GuestQuotaPolicy(maxMemoryMb: 2_048, denyOnExceed: false));
        $overrideDecision = $clampEnforcer->evaluate('guest_peer_override', [
            'memory_mb' => 4_096,
        ], nowUnix: 1_000.0, denyOnExceed: true);
        self::assertFalse($overrideDecision['allowed']);
        self::assertSame('deny', $overrideDecision['action']);
    }

    public function testDeniesExpiredSessionByStartTimeAndElapsedSeconds(): void
    {
        $enforcer = new GuestQuotaEnforcer(new GuestQuotaPolicy(maxSessionSeconds: 600));

        $ok = $enforcer->evaluate('guest_dur', ['session_elapsed_seconds' => 599], nowUnix: 2_000.0);
        self::assertTrue($ok['allowed']);
        self::assertSame(1, $ok['effective']['session_remaining_seconds']);

        $expiredByElapsed = $enforcer->evaluate('guest_dur', ['session_elapsed_seconds' => 600], nowUnix: 2_001.0);
        self::assertFalse($expiredByElapsed['allowed']);
        self::assertSame('deny', $expiredByElapsed['action']);
        self::assertSame(0, $expiredByElapsed['effective']['session_remaining_seconds']);

        $expiredByStart = $enforcer->evaluate('guest_dur', ['session_started_at_unix' => 1_000], nowUnix: 1_605.0);
        self::assertFalse($expiredByStart['allowed']);
        self::assertSame('deny', $expiredByStart['action']);
        self::assertStringContainsString('duration', implode(' ', $expiredByStart['reasons']));
    }

    public function testDeniesRateLimitExceededAndResetsAfterSlidingWindow(): void
    {
        $enforcer = new GuestQuotaEnforcer(new GuestQuotaPolicy(maxOpsPerMinute: 3));

        self::assertTrue($enforcer->evaluate('guest_a', [], 100.0)['allowed']);
        self::assertTrue($enforcer->evaluate('guest_a', [], 110.0)['allowed']);
        self::assertTrue($enforcer->evaluate('guest_a', [], 120.0)['allowed']);

        // Fourth op inside 60s window is denied, while a separate guest is unaffected.
        $denied = $enforcer->evaluate('guest_a', [], 130.0);
        self::assertFalse($denied['allowed']);
        self::assertSame('deny', $denied['action']);
        self::assertStringContainsString('rate limit', implode(' ', $denied['reasons']));
        self::assertSame(3, $denied['effective']['ops_in_window']);

        self::assertTrue($enforcer->evaluate('guest_b', [], 130.0)['allowed']);

        // At t = 160.0 (60s after t = 100.0), oldest slot expires and guest_a can proceed.
        $recovered = $enforcer->evaluate('guest_a', [], 160.0);
        self::assertTrue($recovered['allowed']);
        self::assertSame('allow', $recovered['action']);
        self::assertSame(3, $recovered['effective']['ops_in_window']);

        // Explicit guest reset clears window immediately.
        $enforcer->resetGuest('guest_a');
        $afterReset = $enforcer->evaluate('guest_a', [], 161.0);
        self::assertTrue($afterReset['allowed']);
        self::assertSame(1, $afterReset['effective']['ops_in_window']);
    }

    public function testDeniesVirtualDisplayOnlyViolationWhenPhysicalDisplayRequested(): void
    {
        $enforcer = new GuestQuotaEnforcer(new GuestQuotaPolicy(virtualDisplayOnly: true));

        $deniedFlag = $enforcer->evaluate('guest_disp_1', ['virtual_display' => false], nowUnix: 1_000.0);
        self::assertFalse($deniedFlag['allowed']);
        self::assertSame('deny', $deniedFlag['action']);
        self::assertTrue($deniedFlag['effective']['virtual_display']);
        self::assertStringContainsString('virtual display', implode(' ', $deniedFlag['reasons']));

        $deniedMode = $enforcer->evaluate('guest_disp_2', ['virtual_display' => true, 'display_mode' => 'physical'], nowUnix: 1_000.0);
        self::assertFalse($deniedMode['allowed']);
        self::assertSame('deny', $deniedMode['action']);

        $relaxed = new GuestQuotaEnforcer(new GuestQuotaPolicy(virtualDisplayOnly: false));
        $allowedPhysical = $relaxed->evaluate('guest_disp_3', ['virtual_display' => false, 'display_mode' => 'physical'], nowUnix: 1_000.0);
        self::assertTrue($allowedPhysical['allowed']);
        self::assertSame('allow', $allowedPhysical['action']);
        self::assertFalse($allowedPhysical['effective']['virtual_display']);
    }

    public function testDecisionOutputContainsNoHostMachineIdentifiers(): void
    {
        $enforcer = new GuestQuotaEnforcer(new GuestQuotaPolicy(maxFps: 30, virtualDisplayOnly: true));
        $decision = $enforcer->evaluate('guest_opaque_99', [
            'fps' => 120,
            'virtual_display' => false,
            'session_elapsed_seconds' => 4_000,
        ], nowUnix: 5_000.0);

        $encoded = strtolower((string) json_encode($decision, JSON_THROW_ON_ERROR));

        $hostname = gethostname();
        if (is_string($hostname) && strlen($hostname) >= 3) {
            self::assertStringNotContainsString(strtolower($hostname), $encoded);
        }
        $user = get_current_user();
        if (strlen($user) >= 3) {
            self::assertStringNotContainsString(strtolower($user), $encoded);
        }
        self::assertStringNotContainsString('guest_opaque_99', $encoded);
        self::assertStringNotContainsString(strtolower(php_uname('n')), $encoded);
        self::assertStringNotContainsString(strtolower(DIRECTORY_SEPARATOR . 'home' . DIRECTORY_SEPARATOR), $encoded);
        self::assertArrayNotHasKey('hostname', $decision['effective']);
        self::assertArrayNotHasKey('username', $decision['effective']);
        self::assertArrayNotHasKey('ip', $decision['effective']);
    }
}
