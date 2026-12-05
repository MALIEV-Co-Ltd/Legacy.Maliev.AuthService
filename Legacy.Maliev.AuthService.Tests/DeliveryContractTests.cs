namespace Legacy.Maliev.AuthService.Tests;

/// <summary>
/// Checks repository delivery contracts without publishing images or applying deployment resources.
/// </summary>
public sealed class DeliveryContractTests
{
    /// <summary>
    /// Checks that the Docker context excludes repository metadata, build output, and test artifacts.
    /// </summary>
    [Fact]
    public void DockerContext_ExcludesBuildAndRepositoryArtifacts()
    {
        var dockerIgnore = File.ReadAllText(Path.Combine(FindRepositoryRoot(), ".dockerignore"));

        Assert.Contains(".git", dockerIgnore, StringComparison.Ordinal);
        Assert.Contains("**/bin", dockerIgnore, StringComparison.Ordinal);
        Assert.Contains("**/obj", dockerIgnore, StringComparison.Ordinal);
        Assert.Contains("**/TestResults", dockerIgnore, StringComparison.Ordinal);
        Assert.Contains("artifacts/", dockerIgnore, StringComparison.Ordinal);

        var rules = dockerIgnore.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => !line.StartsWith('#')).ToArray();
        string[] expectedRules =
        [
            ".git",
            ".github",
            "**/bin",
            "**/obj",
            "**/TestResults",
            "artifacts/",
            "*.user",
            "*.suo",
            ".vs",
            ".idea",
            "**/*.env",
            "**/.env",
            "**/.env.*",
            "**/*.log",
            "**/*.tmp",
            "**/*.nupkg",
            "deploy/",
            "**/.git",
            "**/.gitignore",
            "**/.github",
            "**/.vscode",
            "**/.vs",
            "**/.idea",
            "**/out",
            "**/node_modules",
            "**/dist",
            "**/coverage",
            "**/*.suo",
            "**/*.user",
            "**/*.csproj.user",
            "**/*.cache",
            "**/*.swp",
            "**/*.swo",
            "**/*.ps1",
            "**/*.cmd",
            "**/*.sh",
            "**/*.yml",
            "**/*.yaml",
            "**/Dockerfile.dockerignore",
        ];
        Assert.Equal(expectedRules.Order(StringComparer.Ordinal), rules.Order(StringComparer.Ordinal));

        var root = FindRepositoryRoot();
        var dockerfile = File.ReadAllText(Path.Combine(root, "Legacy.Maliev.AuthService.Api", "Dockerfile"));
        Assert.Contains("COPY . .", dockerfile.Split('\n', StringSplitOptions.TrimEntries));
        string[] requiredInputs =
        [
            "Directory.Build.props",
            "Legacy.Maliev.AuthService.Api/Legacy.Maliev.AuthService.Api.csproj",
            "Legacy.Maliev.AuthService.Application/Legacy.Maliev.AuthService.Application.csproj",
            "Legacy.Maliev.AuthService.Domain/Legacy.Maliev.AuthService.Domain.csproj",
            "Legacy.Maliev.AuthService.Infrastructure/Legacy.Maliev.AuthService.Infrastructure.csproj",
            "Legacy.Maliev.AuthService.Api/Program.cs",
            "Legacy.Maliev.AuthService.Api/appsettings.json",
            "Legacy.Maliev.AuthService.Api/appsettings.Development.json",
            "Legacy.Maliev.AuthService.Application/AuthContracts.cs",
            "Legacy.Maliev.AuthService.Domain/LegacyIdentity.cs",
            "Legacy.Maliev.AuthService.Infrastructure/LegacyIdentityContexts.cs",
        ];
        Assert.All(requiredInputs, relativePath => Assert.True(
            File.Exists(Path.Combine(root, relativePath)), $"Required Docker build input is missing: {relativePath}"));
    }

    /// <summary>
    /// Checks that deployment manifests remain in the legacy namespace and do not provision infrastructure.
    /// </summary>
    [Fact]
    public void KubernetesResources_AreConfinedToLegacyNamespaceAndDoNotProvisionInfrastructure()
    {
        var root = FindRepositoryRoot();
        var manifests = Directory.GetFiles(Path.Combine(root, "deploy", "base"), "*.yaml");
        var combined = string.Join('\n', manifests.Select(File.ReadAllText));

        Assert.NotEmpty(manifests);
        Assert.DoesNotContain("kind: Cluster", combined, StringComparison.Ordinal);
        Assert.DoesNotContain("kind: NodePool", combined, StringComparison.Ordinal);
        Assert.DoesNotContain("CloudSQL", combined, StringComparison.OrdinalIgnoreCase);
        Assert.All(
            manifests.Where(path => !path.EndsWith("kustomization.yaml", StringComparison.Ordinal)),
            path => Assert.Contains("namespace: maliev-legacy", File.ReadAllText(path), StringComparison.Ordinal));
    }

    /// <summary>
    /// Checks bounded non-root deployment settings and runtime secret projection.
    /// </summary>
    [Fact]
    public void Deployment_IsResourceBoundedNonRootAndUsesRuntimeSecretProjection()
    {
        var deployment = File.ReadAllText(
            Path.Combine(FindRepositoryRoot(), "deploy", "base", "deployment.yaml"));

        Assert.Contains("replicas: 1", deployment, StringComparison.Ordinal);
        Assert.Contains("runAsNonRoot: true", deployment, StringComparison.Ordinal);
        Assert.Contains("readOnlyRootFilesystem: true", deployment, StringComparison.Ordinal);
        Assert.Contains("drop: [\"ALL\"]", deployment, StringComparison.Ordinal);
        Assert.Contains("name: legacy-maliev-auth-runtime", deployment, StringComparison.Ordinal);
        Assert.Contains("requests:", deployment, StringComparison.Ordinal);
        Assert.Contains("limits:", deployment, StringComparison.Ordinal);
    }

    /// <summary>
    /// Checks the HTTPS egress rule used to refresh Google identity certificates.
    /// </summary>
    [Fact]
    public void NetworkPolicy_AllowsOnlyHttpsForGoogleIdentityCertificateRefresh()
    {
        var policy = File.ReadAllText(
            Path.Combine(FindRepositoryRoot(), "deploy", "base", "network-policy.yaml"));

        Assert.Contains("cidr: 0.0.0.0/0", policy, StringComparison.Ordinal);
        Assert.Contains("- protocol: TCP\n          port: 443", policy, StringComparison.Ordinal);
    }

    /// <summary>
    /// Checks readiness registration for the customer, employee, and refresh-session PostgreSQL stores.
    /// </summary>
    [Fact]
    public void Readiness_ProbesEveryAuthPostgresStore()
    {
        var program = File.ReadAllText(
            Path.Combine(FindRepositoryRoot(), "Legacy.Maliev.AuthService.Api", "Program.cs"));

        Assert.Contains(
            ".AddDbContextCheck<CustomerIdentityDbContext>(\"auth_customer_identity\", tags: [\"db\", \"ready\"])",
            program,
            StringComparison.Ordinal);
        Assert.Contains(
            ".AddDbContextCheck<EmployeeIdentityDbContext>(\"auth_employee_identity\", tags: [\"db\", \"ready\"])",
            program,
            StringComparison.Ordinal);
        Assert.Contains(
            ".AddDbContextCheck<RefreshSessionDbContext>(\"auth_refresh_sessions\", tags: [\"db\", \"ready\"])",
            program,
            StringComparison.Ordinal);
    }

    /// <summary>
    /// Checks the explicit deployment enablement, protected environment, and pinned publication workflow.
    /// </summary>
    [Fact]
    public void PublishWorkflow_IsProtectedByExplicitCostAndMigrationGate()
    {
        var workflow = File.ReadAllText(
            Path.Combine(FindRepositoryRoot(), ".github", "workflows", "publish-image.yml"));

        Assert.Contains("vars.LEGACY_DEPLOY_ENABLED == 'true'", workflow, StringComparison.Ordinal);
        Assert.Contains("Legacy.Maliev.Workflows/.github/workflows/publish-image.yml@d583f55473f47f72d33b51060fa5d14e0974daf5", workflow, StringComparison.Ordinal);
        Assert.Contains("legacy-production", workflow, StringComparison.Ordinal);
        Assert.DoesNotContain("kubectl apply", workflow, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Checks .NET 11 image inputs, non-root execution, and pinned shared dependency checkouts.
    /// </summary>
    [Fact]
    public void Dockerfile_UsesDotNet11AndRunsAsNonRoot()
    {
        var dockerfile = File.ReadAllText(
            Path.Combine(FindRepositoryRoot(), "Legacy.Maliev.AuthService.Api", "Dockerfile"));

        Assert.Contains("dotnet/sdk:11.0.100-alpine3.24", dockerfile, StringComparison.Ordinal);
        Assert.Contains("test \"$(dotnet --version)\" = 11.0.100", dockerfile, StringComparison.Ordinal);
        Assert.Contains("dotnet/aspnet:11.0.0-alpine3.24", dockerfile, StringComparison.Ordinal);
        Assert.Contains("USER $APP_UID", dockerfile, StringComparison.Ordinal);
        Assert.Contains("checkout 66705d26459ec39336388dba148832a5af19e896", dockerfile, StringComparison.Ordinal);
        Assert.Contains("checkout 78e48ffc4ee000df0510cba5e7c7a3c4c4d539d7", dockerfile, StringComparison.Ordinal);

    }

    /// <summary>
    /// Checks that build and delivery references use public legacy dependency identities rather than original repositories.
    /// </summary>
    [Fact]
    public void SharedDependencies_UseOnlyPublicLegacyRepositoryAndPackageIdentities()
    {
        var root = FindRepositoryRoot();
        var apiProject = File.ReadAllText(Path.Combine(
            root,
            "Legacy.Maliev.AuthService.Api",
            "Legacy.Maliev.AuthService.Api.csproj"));
        var workflow = File.ReadAllText(Path.Combine(root, ".github", "workflows", "_build-and-test.yml"));
        var dockerfile = File.ReadAllText(Path.Combine(root, "Legacy.Maliev.AuthService.Api", "Dockerfile"));
        // Original dependencies belong only to the isolated acceptance copy, never delivery.
        var combined = string.Join('\n', apiProject, dockerfile);

        Assert.Contains("Legacy.Maliev.ServiceDefaults", apiProject, StringComparison.Ordinal);
        Assert.Contains("MALIEV-Co-Ltd/Legacy.Maliev.ServiceDefaults", workflow, StringComparison.Ordinal);
        Assert.Contains("ref: 66705d26459ec39336388dba148832a5af19e896", workflow, StringComparison.Ordinal);
        Assert.Contains("MALIEV-Co-Ltd/Legacy.Maliev.CompatibilityContracts", workflow, StringComparison.Ordinal);
        Assert.Contains("MALIEV-Co-Ltd/Legacy.Maliev.ServiceDefaults.git", dockerfile, StringComparison.Ordinal);
        Assert.Contains("MALIEV-Co-Ltd/Legacy.Maliev.CompatibilityContracts.git", dockerfile, StringComparison.Ordinal);
        Assert.DoesNotContain("MALIEV-Co-Ltd/Maliev.Aspire", combined, StringComparison.Ordinal);
        Assert.DoesNotContain("MALIEV-Co-Ltd/Maliev.MessagingContracts", combined, StringComparison.Ordinal);
        Assert.DoesNotContain("Include=\"Maliev.Aspire.ServiceDefaults\"", apiProject, StringComparison.Ordinal);
    }

    /// <summary>
    /// Checks explicit test discovery and the cross-platform coverage collector reference.
    /// </summary>
    [Fact]
    public void TestProject_IsDiscoverableAndPublishesXplatCoverage()
    {
        var testProject = File.ReadAllText(
            Path.Combine(FindRepositoryRoot(), "Legacy.Maliev.AuthService.Tests", "Legacy.Maliev.AuthService.Tests.csproj"));

        Assert.Contains("<IsTestProject>true</IsTestProject>", testProject, StringComparison.Ordinal);
        Assert.Contains("<PackageReference Include=\"coverlet.collector\" Version=\"6.0.4\" />", testProject, StringComparison.Ordinal);
    }

    /// <summary>
    /// Checks the exact documented legacy-web service permission list.
    /// </summary>
    [Fact]
    public void DeploymentContract_ListsTheExactLegacyWebServicePermissions()
    {
        var deploymentContract = File.ReadAllText(
            Path.Combine(FindRepositoryRoot(), "deploy", "README.md"));
        var permissionParagraph = System.Text.RegularExpressions.Regex.Match(
            deploymentContract,
            "numbered permission entries for only (?<permissions>.+?)\\. Web receives",
            System.Text.RegularExpressions.RegexOptions.Singleline);
        Assert.True(permissionParagraph.Success, "The legacy-web permission contract paragraph was not found.");

        var permissions = System.Text.RegularExpressions.Regex.Matches(
                permissionParagraph.Groups["permissions"].Value,
                "`([^`]+)`")
            .Select(match => match.Groups[1].Value)
            .ToArray();

        Assert.Equal(
            [
                "legacy-auth.customer-self-service",
                "legacy-customer.customers.create",
                "legacy-customer.customers.delete",
                "legacy-customer.customers.read",
                "legacy-customer.customers.update",
                "legacy-customer.addresses.create",
                "legacy-customer.addresses.update",
                "legacy-customer.companies.create",
                "legacy-customer.companies.update",
                "legacy-customer.companies.delete",
                "legacy.customer-orders.read",
                "legacy.customer-orders.cancel",
                "legacy.customer-quotations.read",
                "legacy-contact.messages.create",
                "legacy.quotation-requests.create",
                "legacy.quotation-files.write",
                "legacy-file.uploads.create",
                "legacy-file.uploads.delete",
                "legacy.notifications.send",
            ],
            permissions);
    }

    /// <summary>
    /// Checks that the documented source-owned addition is only the legacy-web currency-read grant.
    /// </summary>
    [Fact]
    public void DeploymentContract_RegistersOnlyWebCurrencyReadAsSourceOwnedGrant()
    {
        var contract = File.ReadAllText(Path.Combine(FindRepositoryRoot(), "deploy", "README.md"));
        var paragraph = System.Text.RegularExpressions.Regex.Match(contract,
            "normal Auth source registry adds only `(?<permission>[^`]+)` to credential-verified `legacy-web`");
        Assert.True(paragraph.Success);
        Assert.Equal(Legacy.Maliev.AuthService.Application.LegacyAccessTokenPermissions.CatalogCurrenciesRead,
            paragraph.Groups["permission"].Value);
    }

    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Legacy.Maliev.AuthService.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new DirectoryNotFoundException("Repository root was not found.");
    }
}
