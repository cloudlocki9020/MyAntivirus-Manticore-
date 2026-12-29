using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;

namespace Manticore.Update;

/// <summary>
/// نتیجهٔ اعتبارسنجی یک SAML Assertion.
/// </summary>
public sealed record SamlAssertionResult(bool Valid, string Message, string Subject = "", string Issuer = "");

/// <summary>
/// SSO با SAML 2.0 برای سطح Enterprise (قابلیت <c>sso</c>): ساخت AuthnRequest،
/// متادیتای SP و اعتبارسنجی Assertion امضاشده با گواهی IdP.
/// <para>
/// اعتبارسنجی بدون وابستگی بیرونی: متن canonical شدهٔ Assertion (با حذف بلوک
/// <c>ds:Signature</c>) با RSA-SHA256 و کلید عمومی گواهی IdP بررسی می‌شود، سپس
/// پنجرهٔ زمانی <c>Conditions</c> (<c>NotBefore</c>/<c>NotOnOrAfter</c>) و وجود
/// <c>Subject/NameID</c>. بدون امضای معتبر هیچ assertion پذیرفته نمی‌شود.
/// </para>
/// </summary>
public static class SamlService
{
    private const string AssertionNs = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string ProtocolNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string DsNs = "http://www.w3.org/2000/09/xmldsig#";

    /// <summary>
    /// ساخت AuthnRequest (SP → IdP). خروجی XML استاندارد SAML 2.0 است که به
    /// <c>&lt;IdP SSO URL&gt;?SAMLRequest=...</c> (Base64 + deflate) فرستاده می‌شود.
    /// </summary>
    public static string BuildAuthnRequest(string idpSsoUrl, string assertionConsumerServiceUrl,
        string spEntityId, string requestId, DateTime issueInstant)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(idpSsoUrl);
        ArgumentException.ThrowIfNullOrWhiteSpace(assertionConsumerServiceUrl);
        var sb = new StringBuilder();
        sb.Append($"<samlp:AuthnRequest xmlns:samlp=\"{ProtocolNs}\" xmlns:saml=\"{AssertionNs}\"");
        sb.Append($" ID=\"{Escape(requestId)}\" Version=\"2.0\" IssueInstant=\"{issueInstant:O}\"");
        sb.Append($" Destination=\"{Escape(idpSsoUrl)}\"");
        sb.Append($" AssertionConsumerServiceURL=\"{Escape(assertionConsumerServiceUrl)}\"");
        sb.Append(" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\">");
        sb.Append($"<saml:Issuer>{Escape(spEntityId)}</saml:Issuer>");
        sb.Append("</samlp:AuthnRequest>");
        return sb.ToString();
    }

    /// <summary>AuthnRequest آمادهٔ ارسال با HTTP-Redirect: Base64 + deflate.</summary>
    public static string EncodeAuthnRequest(string xml)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(xml);
        using var outStream = new MemoryStream();
        using (var deflate = new System.IO.Compression.DeflateStream(outStream,
                   System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
        {
            var bytes = Encoding.UTF8.GetBytes(xml);
            deflate.Write(bytes, 0, bytes.Length);
        }
        return Convert.ToBase64String(outStream.ToArray());
    }

    /// <summary>متادیتای SP (EntityDescriptor) برای ثبت در IdP.</summary>
    public static string BuildSpMetadata(string entityId, string assertionConsumerServiceUrl)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(entityId);
        ArgumentException.ThrowIfNullOrWhiteSpace(assertionConsumerServiceUrl);
        return $"""
        <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{Escape(entityId)}">
          <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true"
              protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
            <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                Location="{Escape(assertionConsumerServiceUrl)}" index="1" isDefault="true"/>
          </md:SPSSODescriptor>
        </md:EntityDescriptor>
        """;
    }

    /// <summary>
    /// امضای Assertion برای تست‌ها/ابزار داخلی: متن canonical را با کلید خصوصی
    /// گواهی (RSA-SHA256) امضا و به‌صورت <c>ds:Signature</c> داخل Assertion می‌گذارد.
    /// </summary>
    public static string SignAssertionForTests(string assertionXml, X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using var rsa = certificate.GetRSAPrivateKey()
            ?? throw new InvalidOperationException("certificate has no RSA private key");
        var (doc, assertion) = ParseAssertion(assertionXml);
        var signatureValue = Convert.ToBase64String(rsa.SignData(
            Encoding.UTF8.GetBytes(CanonicalAssertion(assertion)), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var signature = doc.CreateElement("ds", "Signature", DsNs);
        var signedInfo = doc.CreateElement("ds", "SignedInfo", DsNs);
        var canonicalization = doc.CreateElement("ds", "CanonicalizationMethod", DsNs);
        canonicalization.SetAttribute("Algorithm", "http://www.w3.org/2001/10/xml-exc-c14n#");
        signedInfo.AppendChild(canonicalization);
        var method = doc.CreateElement("ds", "SignatureMethod", DsNs);
        method.SetAttribute("Algorithm", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");
        signedInfo.AppendChild(method);
        signature.AppendChild(signedInfo);
        var value = doc.CreateElement("ds", "SignatureValue", DsNs);
        value.InnerText = signatureValue;
        signature.AppendChild(value);
        assertion.AppendChild(signature);
        return doc.OuterXml;
    }

    /// <summary>
    /// اعتبارسنجی Assertion: امضای RSA-SHA256 با گواهی IdP، سپس پنجرهٔ زمانی Conditions.
    /// گواهی به‌صورت Base64 DER (همان فرمت فیلد <c>X509Certificate</c> در متادیتای IdP).
    /// </summary>
    public static SamlAssertionResult ValidateAssertion(string assertionXml, string idpCertificateBase64,
        DateTime utcNow, TimeSpan? clockSkew = null)
    {
        if (string.IsNullOrWhiteSpace(assertionXml))
            return new SamlAssertionResult(false, "assertion is empty");
        if (string.IsNullOrWhiteSpace(idpCertificateBase64))
            return new SamlAssertionResult(false, "no IdP certificate configured");
        var skew = clockSkew ?? TimeSpan.FromMinutes(2);
        X509Certificate2 cert;
        try
        {
            cert = new X509Certificate2(Convert.FromBase64String(idpCertificateBase64.Trim()));
        }
        // INTENTIONAL-CATCH: گواهی IdP خراب/نامعتبر یعنی «SSO در دسترس نیست»، نه کرش.
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            return new SamlAssertionResult(false, "IdP certificate is invalid");
        }

        XmlDocument doc;
        XmlElement assertion;
        try
        {
            (doc, assertion) = ParseAssertion(assertionXml);
        }
        // INTENTIONAL-CATCH: XML ناسالم ورودی مهاجم است؛ فقط «رد» می‌شود.
        catch (Exception ex) when (ex is XmlException or ArgumentException or InvalidOperationException)
        {
            return new SamlAssertionResult(false, "assertion XML is invalid");
        }

        // امضا: باید ds:Signature با ds:SignatureValue داخل Assertion باشد.
        var signatureElement = assertion.SelectSingleNode("*[local-name()='Signature' and namespace-uri()='" + DsNs + "']") as XmlElement;
        if (signatureElement is null)
            return new SamlAssertionResult(false, "assertion has no XML signature");
        var signatureValueText = signatureElement.SelectSingleNode("*[local-name()='SignatureValue']")?.InnerText?.Trim();
        if (string.IsNullOrWhiteSpace(signatureValueText))
            return new SamlAssertionResult(false, "assertion signature value is missing");
        byte[] signatureBytes;
        try { signatureBytes = Convert.FromBase64String(signatureValueText); }
        // INTENTIONAL-CATCH: امضای Base64 ناسالم = رد assertion.
        catch (FormatException) { return new SamlAssertionResult(false, "assertion signature is not valid base64"); }

        using var rsa = cert.GetRSAPublicKey();
        if (rsa is null) return new SamlAssertionResult(false, "IdP certificate has no RSA public key");
        // متن امضاشده = Assertion بدون بلوک امضا (همان چیزی که SignAssertionForTests امضا کرد).
        var canonical = CanonicalAssertion(assertion);
        var signatureOk = rsa.VerifyData(Encoding.UTF8.GetBytes(canonical), signatureBytes,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (!signatureOk)
            return new SamlAssertionResult(false, "assertion signature does not match the IdP certificate");

        var issuer = TextOf(assertion, "Issuer");
        var subject = TextOf(assertion, "NameID");
        if (string.IsNullOrWhiteSpace(subject))
            return new SamlAssertionResult(false, "assertion has no Subject NameID");

        var conditions = assertion.SelectSingleNode("*[local-name()='Conditions']") as XmlElement;
        if (conditions is not null)
        {
            var notBeforeText = conditions.GetAttribute("NotBefore");
            var notOnOrAfterText = conditions.GetAttribute("NotOnOrAfter");
            if (DateTime.TryParse(notBeforeText, null, System.Globalization.DateTimeStyles.RoundtripKind, out var notBefore)
                && utcNow + skew < notBefore.ToUniversalTime())
                return new SamlAssertionResult(false, "assertion is not valid yet (NotBefore)");
            if (DateTime.TryParse(notOnOrAfterText, null, System.Globalization.DateTimeStyles.RoundtripKind, out var notOnOrAfter)
                && utcNow - skew >= notOnOrAfter.ToUniversalTime())
                return new SamlAssertionResult(false, "assertion has expired (NotOnOrAfter)");
        }
        return new SamlAssertionResult(true, "assertion signature and validity window are OK", subject, issuer);
    }

    private static (XmlDocument Doc, XmlElement Assertion) ParseAssertion(string xml)
    {
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        doc.LoadXml(xml);
        var assertion = doc.DocumentElement;
        if (assertion is null || !string.Equals(assertion.LocalName, "Assertion", StringComparison.Ordinal))
            throw new InvalidOperationException("root element is not a SAML Assertion");
        return (doc, assertion);
    }

    /// <summary>
    /// متن canonical برای امضا: خود Assertion بدون بلوک <c>ds:Signature</c>، با
    /// ویژگی‌ها مرتب‌شده (ترتیب الفبایی نام). ساده و قطعی تا امضا روی هر پلتفرم
    /// یکسان بازبینی شود.
    /// </summary>
    private static string CanonicalAssertion(XmlElement assertion)
    {
        var clone = (XmlElement)assertion.CloneNode(deep: true);
        var signature = clone.SelectSingleNode("*[local-name()='Signature' and namespace-uri()='" + DsNs + "']");
        if (signature is not null) clone.RemoveChild(signature);
        var sb = new StringBuilder();
        WriteCanonical(clone, sb);
        return sb.ToString();
    }

    private static void WriteCanonical(XmlElement element, StringBuilder sb)
    {
        sb.Append('<').Append(element.LocalName);
        foreach (var attr in element.Attributes.Cast<XmlAttribute>().OrderBy(a => a.Name, StringComparer.Ordinal))
            sb.Append(' ').Append(attr.Name).Append("=\"").Append(Escape(attr.Value)).Append('"');
        sb.Append('>');
        foreach (var child in element.ChildNodes)
        {
            if (child is XmlElement childElement) WriteCanonical(childElement, sb);
            else if (child is XmlCharacterData text) sb.Append(Escape(text.Data));
        }
        sb.Append("</").Append(element.LocalName).Append('>');
    }

    private static string TextOf(XmlElement parent, string localName)
    {
        var node = parent.SelectSingleNode(".//*[local-name()='" + localName + "']");
        return node?.InnerText?.Trim() ?? string.Empty;
    }

    private static string Escape(string? value) => System.Security.SecurityElement.Escape(value ?? string.Empty) ?? string.Empty;
}
