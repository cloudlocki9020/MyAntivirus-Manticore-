using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Manticore.Update;
using Xunit;

namespace Manticore.Tests;

/// <summary>
/// SSO/SAML برای سطح Enterprise: ساخت AuthnRequest، بررسی امضای XML و پنجرهٔ
/// زمانی، رد assertion بدون امضای معتبر و تولید فایل متادیتای SP. هیچ شبکه‌ای لازم نیست.
/// </summary>
public class SsoSamlTests
{
    private static (string CertBase64, X509Certificate2 Cert) MakeCert()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=manticore-idp-test", rsa, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        // Exportable است تا کلید خصوصی برای امضای assertion در تست در دسترس باشد.
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var pfx = cert.Export(X509ContentType.Pfx);
        var withKey = new X509Certificate2(pfx, (string?)null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
        return (Convert.ToBase64String(cert.RawData), withKey);
    }

    [Fact]
    public void AuthnRequest_IsWellFormed_AndCarriesIds()
    {
        var xml = SamlService.BuildAuthnRequest("https://idp.example/sso", "https://sp.manticore.example/acs",
            "manticore-sp", "id-123", DateTime.UtcNow);
        Assert.Contains("AuthnRequest", xml);
        Assert.Contains("id-123", xml);
        Assert.Contains("https://sp.manticore.example/acs", xml);
        Assert.Contains("manticore-sp", xml);
    }

    [Fact]
    public void Metadata_ContainsAcsAndEntityId()
    {
        var xml = SamlService.BuildSpMetadata("https://sp.manticore.example", "https://sp.manticore.example/acs");
        Assert.Contains("EntityDescriptor", xml);
        Assert.Contains("https://sp.manticore.example/acs", xml);
        Assert.Contains("AssertionConsumerService", xml);
    }

    [Fact]
    public void ValidateAssertion_RejectsUnsignedXml()
    {
        var (cert, certObj) = MakeCert();
        var xml = """
        <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1" Version="2.0"
            IssueInstant="2026-12-30T00:00:00Z">
          <saml:Issuer>https://idp.example</saml:Issuer>
          <saml:Subject><saml:NameID>alice@acme.example</saml:NameID></saml:Subject>
          <saml:Conditions NotBefore="2026-12-29T00:00:00Z" NotOnOrAfter="2026-12-31T00:00:00Z"/>
        </saml:Assertion>
        """;
        var result = SamlService.ValidateAssertion(xml, cert, DateTime.UtcNow);
        Assert.False(result.Valid);
        Assert.Contains("signature", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ValidateAssertion_RejectsTamperedSignature()
    {
        var (cert, certObj) = MakeCert();
        var xml = SamlService.SignAssertionForTests("""
        <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1" Version="2.0"
            IssueInstant="2026-12-30T00:00:00Z">
          <saml:Issuer>https://idp.example</saml:Issuer>
          <saml:Subject><saml:NameID>alice@acme.example</saml:NameID></saml:Subject>
        </saml:Assertion>
        """, certObj);
        // دست‌کاری محتوا پس از امضا
        var tampered = xml.Replace("alice@acme.example", "mallory@acme.example");
        var result = SamlService.ValidateAssertion(tampered, cert, DateTime.UtcNow);
        Assert.False(result.Valid);
    }

    [Fact]
    public void ValidateAssertion_RejectsExpiredConditions()
    {
        var (cert, certObj) = MakeCert();
        var xml = SamlService.SignAssertionForTests("""
        <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1" Version="2.0"
            IssueInstant="2020-01-01T00:00:00Z">
          <saml:Issuer>https://idp.example</saml:Issuer>
          <saml:Subject><saml:NameID>alice@acme.example</saml:NameID></saml:Subject>
          <saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2020-01-02T00:00:00Z"/>
        </saml:Assertion>
        """, certObj);
        var result = SamlService.ValidateAssertion(xml, cert, DateTime.UtcNow);
        Assert.False(result.Valid);
    }

    [Fact]
    public void ValidateAssertion_AcceptsValidSignatureWithinWindow()
    {
        var (cert, certObj) = MakeCert();
        var now = DateTime.UtcNow;
        var xml = SamlService.SignAssertionForTests($"""
        <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a1" Version="2.0"
            IssueInstant="{now:O}">
          <saml:Issuer>https://idp.example</saml:Issuer>
          <saml:Subject><saml:NameID>alice@acme.example</saml:NameID></saml:Subject>
          <saml:Conditions NotBefore="{now.AddMinutes(-5):O}" NotOnOrAfter="{now.AddMinutes(5):O}"/>
        </saml:Assertion>
        """, certObj);
        var result = SamlService.ValidateAssertion(xml, cert, now);
        Assert.True(result.Valid, result.Message);
        Assert.Equal("alice@acme.example", result.Subject);
    }

    [Fact]
    public void LicenseFeature_IsSso_ForEnterprise()
    {
        Assert.Contains(LicenseService.FeatureNames.Sso, LicenseService.FeaturesFor(LicenseTier.Enterprise));
        Assert.DoesNotContain(LicenseService.FeatureNames.Sso, LicenseService.FeaturesFor(LicenseTier.Pro));
    }
}
