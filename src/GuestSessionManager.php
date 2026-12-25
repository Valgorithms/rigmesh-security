<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Security;

use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Dto\GuestSessionDescriptor;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\PeerTrustTier;

/**
 * Manages single-use time-boxed guest invites, rate-limited redemption, idle expiry,
 * hard host-admin scope filtering, and instant kick/revocation.
 */
final class GuestSessionManager
{
    /** @var list<CapabilityScope> */
    public const array FORBIDDEN_GUEST_SCOPES = [
        CapabilityScope::Lifecycle,
        CapabilityScope::EnvManage,
        CapabilityScope::Control,
        CapabilityScope::StorageWrite,
        CapabilityScope::StorageDelete,
        CapabilityScope::RamPoolWrite,
        CapabilityScope::AudioControl,
        CapabilityScope::NetObserve,
        CapabilityScope::NetTunnelLoopback,
        CapabilityScope::NetLanForward,
        CapabilityScope::NetInternetProxy,
        CapabilityScope::NetVpnExit,
    ];

    /** @var array<string, array{grant: GuestSessionGrant, consumed: bool}> inviteCode => entry */
    private array $invites = [];

    /** @var array<string, array{desc: GuestSessionDescriptor, last_activity_unix: int}> sessionId => state */
    private array $sessions = [];

    private readonly AuthRateLimiter $rateLimiter;

    public function __construct(?AuthRateLimiter $rateLimiter = null)
    {
        $this->rateLimiter = $rateLimiter ?? new AuthRateLimiter(maxFailures: 5, windowSeconds: 60.0);
    }

    /**
     * @param list<CapabilityScope> $requestedScopes
     * @param list<string> $allowedApplications
     */
    public function issueInvite(
        PeerTrustTier $trustTier = PeerTrustTier::TimeBoxedGuest,
        array $requestedScopes = [CapabilityScope::StreamView, CapabilityScope::InputGamepad],
        array $allowedApplications = [],
        int $ttlSeconds = 3_600,
        int $idleTimeoutSeconds = 900,
        int $maxBitrateKbps = 25_000,
        bool $wanAllowed = false,
        ?int $nowUnix = null,
    ): GuestSessionGrant {
        $now = $nowUnix ?? time();
        $filteredScopes = $trustTier === PeerTrustTier::TimeBoxedGuest
            ? self::stripForbiddenGuestScopes($requestedScopes)
            : array_values($requestedScopes);

        $inviteCode = strtoupper(bin2hex(random_bytes(2)) . '-' . bin2hex(random_bytes(2)) . '-' . bin2hex(random_bytes(2)) . '-' . bin2hex(random_bytes(2)));
        $sessionId = 'guest_' . bin2hex(random_bytes(8));
        $grant = new GuestSessionGrant(
            inviteCode: $inviteCode,
            sessionId: $sessionId,
            trustTier: $trustTier,
            grantedScopes: $filteredScopes,
            allowedApplications: array_values($allowedApplications),
            issuedAtUnix: $now,
            expiresAtUnix: $now + max(1, $ttlSeconds),
            idleTimeoutSeconds: max(1, $idleTimeoutSeconds),
            maxBitrateKbps: max(500, $maxBitrateKbps),
            wanAllowed: $wanAllowed,
        );
        $this->invites[$inviteCode] = ['grant' => $grant, 'consumed' => false];

        return $grant;
    }

    public function redeemInvite(
        string $inviteCode,
        string $guestPublicKey,
        string $guestLabel,
        TrustStore $trustStore,
        ?int $nowUnix = null,
    ): GuestSessionDescriptor {
        $now = $nowUnix ?? time();
        $rateKey = DeviceIdentity::peerIdFromPublicKey($guestPublicKey);
        if ($this->rateLimiter->isBlocked($rateKey, (float) $now)) {
            throw new RuntimeException('Too many failed invite attempts; peer temporarily blocked.');
        }

        $normalized = strtoupper(trim($inviteCode));
        $record = $this->invites[$normalized] ?? null;
        if ($record === null || $record['consumed'] || $now > $record['grant']->expiresAtUnix) {
            $this->rateLimiter->recordFailure($rateKey, (float) $now);
            throw new RuntimeException('Invite code is invalid, already used, or expired.');
        }

        $this->invites[$normalized]['consumed'] = true;
        $grant = $record['grant'];

        $peer = $trustStore->trust(
            publicKey: $guestPublicKey,
            label: $guestLabel,
            grantedScopes: $grant->grantedScopes,
            trustTier: $grant->trustTier,
            expiresAtUnix: $grant->expiresAtUnix,
            allowedApplications: $grant->allowedApplications,
        );

        $desc = new GuestSessionDescriptor(
            sessionId: $grant->sessionId,
            peerId: $peer->peerId,
            trustTier: $grant->trustTier,
            grantedScopes: $grant->grantedScopes,
            allowedApplications: $grant->allowedApplications,
            issuedAtUnix: $grant->issuedAtUnix,
            expiresAtUnix: $grant->expiresAtUnix,
            idleTimeoutSeconds: $grant->idleTimeoutSeconds,
            maxBitrateKbps: $grant->maxBitrateKbps,
            wanAllowed: $grant->wanAllowed,
            revoked: false,
        );
        $this->sessions[$grant->sessionId] = ['desc' => $desc, 'last_activity_unix' => $now];

        return $desc;
    }

    public function touchActivity(string $sessionId, ?int $nowUnix = null): void
    {
        if (isset($this->sessions[$sessionId])) {
            $this->sessions[$sessionId]['last_activity_unix'] = $nowUnix ?? time();
        }
    }

    public function isSessionActive(string $sessionId, ?int $nowUnix = null): bool
    {
        $state = $this->sessions[$sessionId] ?? null;
        if ($state === null) {
            return false;
        }
        $desc = $state['desc'];
        if ($desc->revoked) {
            return false;
        }
        $now = $nowUnix ?? time();
        if ($now > $desc->expiresAtUnix) {
            return false;
        }
        if ($now - $state['last_activity_unix'] > $desc->idleTimeoutSeconds) {
            return false;
        }

        return true;
    }

    public function kickSession(string $sessionId, TrustStore $trustStore): bool
    {
        $state = $this->sessions[$sessionId] ?? null;
        if ($state === null) {
            return false;
        }
        $old = $state['desc'];
        $this->sessions[$sessionId]['desc'] = new GuestSessionDescriptor(
            sessionId: $old->sessionId,
            peerId: $old->peerId,
            trustTier: $old->trustTier,
            grantedScopes: [],
            allowedApplications: $old->allowedApplications,
            issuedAtUnix: $old->issuedAtUnix,
            expiresAtUnix: $old->expiresAtUnix,
            idleTimeoutSeconds: $old->idleTimeoutSeconds,
            maxBitrateKbps: $old->maxBitrateKbps,
            wanAllowed: $old->wanAllowed,
            revoked: true,
        );
        $trustStore->revoke($old->peerId);

        return true;
    }

    public function kickAllGuests(TrustStore $trustStore): int
    {
        $kicked = 0;
        foreach ($this->sessions as $sessionId => $state) {
            if (!$state['desc']->revoked) {
                $this->kickSession($sessionId, $trustStore);
                $kicked++;
            }
        }

        return $kicked;
    }

    /**
     * @return list<GuestSessionDescriptor>
     */
    public function activeSessions(?int $nowUnix = null): array
    {
        $out = [];
        foreach ($this->sessions as $sessionId => $state) {
            if ($this->isSessionActive($sessionId, $nowUnix)) {
                $out[] = $state['desc'];
            }
        }

        return $out;
    }

    /**
     * @param list<CapabilityScope> $scopes
     * @return list<CapabilityScope>
     */
    public static function stripForbiddenGuestScopes(array $scopes): array
    {
        $out = [];
        foreach ($scopes as $scope) {
            if (!in_array($scope, self::FORBIDDEN_GUEST_SCOPES, true) && !in_array($scope, $out, true)) {
                $out[] = $scope;
            }
        }

        return $out;
    }
}
