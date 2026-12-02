using Legacy.Maliev.AuthService.Application;
using Legacy.Maliev.AuthService.Domain;
using Microsoft.Extensions.Time.Testing;

namespace Legacy.Maliev.AuthService.Tests;

/// <summary>
/// Exercises interactive login, refresh rotation, and revocation against recording identity and session boundaries.
/// </summary>
public sealed class AuthenticationServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 7, 15, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Checks access-token lifetime and refresh-session hashing for a valid legacy password.
    /// </summary>
    /// <returns>A task that completes when the asynchronous assertions finish.</returns>
    [Fact]
    public async Task Login_ValidLegacyPassword_IssuesShortLivedAccessAndHashedRefreshSession()
    {
        var identity = Identity();
        var validator = new StubValidator(identity);
        var store = new RecordingStore();
        var service = CreateService(validator, store);

        var result = await service.LoginAsync(
            new LoginRequest(" user@maliev.com ", "correct password", IdentityKind.Customer), default);

        Assert.True(result.Succeeded);
        Assert.NotNull(result.Tokens);
        Assert.Equal("Bearer", result.Tokens.TokenType);
        Assert.Equal(900, result.Tokens.ExpiresIn);
        Assert.Equal(Now.AddDays(14), result.Tokens.RefreshExpiresAt);
        Assert.Equal("user@maliev.com", validator.UserName);
        Assert.Equal("correct password", validator.Password);
        Assert.NotNull(store.Created);
        Assert.NotEqual(result.Tokens.RefreshToken, store.Created.TokenHash);
        Assert.DoesNotContain(result.Tokens.RefreshToken, store.Created.TokenHash, StringComparison.Ordinal);
    }

    /// <summary>
    /// Checks that rejected credentials create neither tokens nor refresh-session state.
    /// </summary>
    /// <returns>A task that completes when the asynchronous assertions finish.</returns>
    [Fact]
    public async Task Login_InvalidCredentials_ReturnsGenericFailureAndCreatesNoSession()
    {
        var store = new RecordingStore();
        var service = CreateService(new StubValidator(null), store);

        var result = await service.LoginAsync(
            new LoginRequest("missing@maliev.com", "wrong", IdentityKind.Employee), default);

        Assert.False(result.Succeeded);
        Assert.Null(result.Tokens);
        Assert.Null(store.Created);
    }

    /// <summary>
    /// Checks that an unconfirmed employee receives no session or customer recovery action.
    /// </summary>
    /// <returns>A task that completes when the asynchronous assertions finish.</returns>
    [Fact]
    public async Task Login_UnconfirmedEmployee_ReturnsGenericFailureWithoutIssuingSessionOrCustomerAction()
    {
        var identity = Identity() with { Kind = IdentityKind.Employee, EmailConfirmed = false };
        var store = new RecordingStore();
        var actions = new StubLoginActions("must-not-be-issued");
        var service = CreateService(new StubValidator(identity), store, actions);

        var result = await service.LoginAsync(
            new LoginRequest("employee@maliev.com", "validated-password", IdentityKind.Employee), default);

        Assert.False(result.Succeeded);
        Assert.Null(result.Tokens);
        Assert.Null(result.RequiredAction);
        Assert.Null(store.Created);
        Assert.Null(actions.IdentityId);
    }

    /// <summary>
    /// Checks that a confirmed employee can establish a refresh session.
    /// </summary>
    /// <returns>A task that completes when the asynchronous assertions finish.</returns>
    [Fact]
    public async Task Login_ConfirmedEmployee_CanCreateSession()
    {
        var identity = Identity() with { Kind = IdentityKind.Employee, EmailConfirmed = true };
        var store = new RecordingStore();
        var service = CreateService(new StubValidator(identity), store);

        var result = await service.LoginAsync(
            new LoginRequest("employee@maliev.com", "validated-password", IdentityKind.Employee), default);

        Assert.True(result.Succeeded);
        Assert.NotNull(store.Created);
    }

    /// <summary>
    /// Checks that customers needing confirmation or initial password setup receive only the corresponding opaque action.
    /// </summary>
    /// <param name="emailConfirmed">Whether the validated customer has confirmed their email.</param>
    /// <param name="requiresInitialPassword">Whether the validated customer must replace a bootstrap password.</param>
    /// <param name="expectedAction">The opaque recovery action expected instead of a session.</param>
    /// <returns>A task that completes when the asynchronous assertions finish.</returns>
    [Theory]
    [InlineData(true, true, "set_initial_password")]
    [InlineData(false, false, "confirm_email")]
    public async Task Login_ValidCustomerRequiringAction_ReturnsOpaqueActionWithoutCreatingSession(
        bool emailConfirmed,
        bool requiresInitialPassword,
        string expectedAction)
    {
        var identity = Identity() with
        {
            EmailConfirmed = emailConfirmed,
            RequiresInitialPassword = requiresInitialPassword,
        };
        var store = new RecordingStore();
        var actions = new StubLoginActions("opaque-action-token");
        var service = CreateService(new StubValidator(identity), store, actions);

        var result = await service.LoginAsync(
            new LoginRequest("user@maliev.com", "validated-password", IdentityKind.Customer),
            default);

        Assert.False(result.Succeeded);
        Assert.Null(result.Tokens);
        Assert.Equal(expectedAction, result.RequiredAction?.Action);
        Assert.Equal("opaque-action-token", result.RequiredAction?.Token);
        Assert.Null(store.Created);
        Assert.Equal(identity.Id, actions.IdentityId);
    }

    /// <summary>
    /// Checks that an active refresh token is replaced while only its hash crosses the storage boundary.
    /// </summary>
    /// <returns>A task that completes when the asynchronous assertions finish.</returns>
    [Fact]
    public async Task Refresh_ActiveToken_RotatesTokenAndNeverStoresRawValue()
    {
        var store = new RecordingStore
        {
            RotationResult = new RefreshRotationResult(
                RefreshRotationStatus.Succeeded,
                Identity().Id,
                Identity().Kind,
                Identity().SecurityStamp),
        };
        var service = CreateService(new StubValidator(null), store);

        var result = await service.RefreshAsync(new RefreshRequest(new string('r', 64)), default);

        Assert.True(result.Succeeded);
        Assert.NotNull(result.Tokens);
        Assert.NotNull(store.Replacement);
        Assert.NotEqual(result.Tokens.RefreshToken, store.Replacement.TokenHash);
        Assert.Equal(Now.AddDays(14), store.Replacement.ExpiresAt);
    }

    /// <summary>
    /// Checks that invalid and reused refresh tokens share the same public failure without replacement tokens.
    /// </summary>
    /// <param name="status">The session-store rotation outcome to expose as the same public failure.</param>
    /// <returns>A task that completes when the asynchronous assertions finish.</returns>
    [Theory]
    [InlineData(RefreshRotationStatus.Invalid)]
    [InlineData(RefreshRotationStatus.Reused)]
    public async Task Refresh_InvalidOrReusedToken_ReturnsSamePublicFailure(RefreshRotationStatus status)
    {
        var store = new RecordingStore { RotationResult = new RefreshRotationResult(status, null, null, null) };
        var service = CreateService(new StubValidator(null), store);

        var result = await service.RefreshAsync(new RefreshRequest(new string('r', 64)), default);

        Assert.False(result.Succeeded);
        Assert.Null(result.Tokens);
    }

    /// <summary>
    /// Checks that a successful rotation is revoked if the identity is missing or its security stamp changed.
    /// </summary>
    /// <param name="missingIdentity">Whether the active identity lookup returns no identity.</param>
    /// <returns>A task that completes after checking revocation and generic failure.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Refresh_IdentityMissingOrStampChanged_RevokesReplacementWithoutIssuingToken(bool missingIdentity)
    {
        var originalIdentity = Identity();
        var store = new RecordingStore
        {
            RotationResult = new RefreshRotationResult(
                RefreshRotationStatus.Succeeded,
                originalIdentity.Id,
                originalIdentity.Kind,
                originalIdentity.SecurityStamp),
        };
        LegacyIdentity? currentIdentity = missingIdentity
            ? null
            : originalIdentity with { SecurityStamp = "changed-stamp" };
        var issuer = new RecordingTokenIssuer();
        var service = new AuthenticationService(
            new StubValidator(null),
            new StubIdentityReader(currentIdentity),
            issuer,
            store,
            new FakeTimeProvider(Now));

        var result = await service.RefreshAsync(new RefreshRequest(new string('r', 64)), default);

        Assert.False(result.Succeeded);
        Assert.Null(result.Tokens);
        Assert.Null(result.RequiredAction);
        var replacement = Assert.IsType<RefreshSession>(store.Replacement);
        Assert.Equal(replacement.TokenHash, store.RevokedHash);
        Assert.Equal(Now, store.RevokedAt);
        Assert.Equal(0, issuer.CallCount);
    }

    /// <summary>
    /// Checks that revocation passes a hash rather than the raw refresh token to the session store.
    /// </summary>
    /// <returns>A task that completes when the asynchronous assertions finish.</returns>
    [Fact]
    public async Task Revoke_HashesTokenBeforeStoreBoundary()
    {
        var store = new RecordingStore();
        var service = CreateService(new StubValidator(null), store);
        var raw = new string('x', 64);

        await service.RevokeAsync(new RevokeRequest(raw), default);

        Assert.NotNull(store.RevokedHash);
        Assert.NotEqual(raw, store.RevokedHash);
        Assert.Equal(Now, store.RevokedAt);
    }

    private static AuthenticationService CreateService(
        StubValidator validator,
        RecordingStore store,
        ICustomerLoginActionLifecycle? actions = null) =>
        new(
            validator,
            new StubIdentityReader(Identity()),
            new StubTokenIssuer(),
            store,
            new FakeTimeProvider(Now),
            actions ?? new StubLoginActions(null));

    private static LegacyIdentity Identity() =>
        new("legacy-user-id", "user@maliev.com", "user@maliev.com", IdentityKind.Customer, 42, "stamp");

    private sealed class StubValidator(LegacyIdentity? result) : ILegacyCredentialValidator
    {
        public string? UserName { get; private set; }

        public string? Password { get; private set; }

        public Task<LegacyIdentity?> ValidateAsync(
            string userName,
            string password,
            IdentityKind kind,
            CancellationToken cancellationToken)
        {
            UserName = userName;
            this.Password = password;
            return Task.FromResult(result);
        }
    }

    private sealed class RecordingTokenIssuer : IAccessTokenIssuer
    {
        public int CallCount { get; private set; }

        public IssuedAccessToken Issue(LegacyIdentity identity, DateTimeOffset now, Guid? employeeSessionId)
        {
            CallCount++;
            return new IssuedAccessToken("signed.jwt", 900);
        }
    }

    private sealed class StubTokenIssuer : IAccessTokenIssuer
    {
        public IssuedAccessToken Issue(LegacyIdentity identity, DateTimeOffset now, Guid? employeeSessionId) => new("signed.jwt", 900);
    }

    private sealed class StubLoginActions(string? token) : ICustomerLoginActionLifecycle
    {
        public string? IdentityId { get; private set; }

        public Task<string?> IssueInitialPasswordChallengeAsync(
            string identityId,
            string email,
            string securityStamp,
            CancellationToken cancellationToken)
        {
            IdentityId = identityId;
            return Task.FromResult(token);
        }

        public Task<string?> IssueEmailConfirmationRecoveryAsync(
            string identityId,
            string email,
            string securityStamp,
            CancellationToken cancellationToken)
        {
            IdentityId = identityId;
            return Task.FromResult(token);
        }
    }

    private sealed class StubIdentityReader(LegacyIdentity? identity) : ILegacyIdentityReader
    {
        public Task<LegacyIdentity?> FindActiveAsync(
            string identityId,
            IdentityKind kind,
            CancellationToken cancellationToken) => Task.FromResult(identity);
    }

    private sealed class RecordingStore : IRefreshSessionStore
    {
        public RefreshSession? Created { get; private set; }

        public RefreshSession? Replacement { get; private set; }

        public string? RevokedHash { get; private set; }

        public DateTimeOffset? RevokedAt { get; private set; }

        public RefreshRotationResult RotationResult { get; init; } =
            new(RefreshRotationStatus.Invalid, null, null, null);

        public Task CreateAsync(RefreshSession session, CancellationToken cancellationToken)
        {
            Created = session;
            return Task.CompletedTask;
        }

        public Task<RefreshRotationResult> RotateAsync(
            string presentedHash,
            RefreshSession replacement,
            CancellationToken cancellationToken)
        {
            Replacement = replacement;
            return Task.FromResult(RotationResult);
        }

        public Task RevokeFamilyAsync(string tokenHash, DateTimeOffset now, CancellationToken cancellationToken)
        {
            RevokedHash = tokenHash;
            RevokedAt = now;
            return Task.CompletedTask;
        }
    }
}
