using FluentAssertions;
using NUnit.Framework;
using SafeVault.Api.Security;

namespace SafeVault.Tests;

[TestFixture]
public class SanitizationTests
{
    [TestCase("<script>alert(1)</script>")]
    [TestCase("<div>test</div>")]
    [TestCase("<img src=x onerror=alert(1)>")]
    public void Sanitizer_Should_Remove_HTML_Tags(string input)
    {
        var output = InputSanitizer.Sanitize(input);

        output.Should().NotContain("<");
        output.Should().NotContain(">");
    }

    [TestCase("'; DROP TABLE Users;--")]
    [TestCase("'; DELETE FROM Users;--")]
    [TestCase("test'; INSERT INTO Users;--")]
    public void Sanitizer_Should_Remove_SQL_Injection_Attempts(string input)
    {
        var output = InputSanitizer.Sanitize(input);

        output.Should().NotContain(";");
        output.Should().NotContain("'");
        output.Should().NotContain("\"");
    }

    [Test]
    public void Sanitizer_Should_Handle_Null_Input()
    {
        var output = InputSanitizer.Sanitize(null!);
        output.Should().BeEmpty();
    }

    [Test]
    public void Sanitizer_Should_Handle_Empty_String()
    {
        var output = InputSanitizer.Sanitize("");
        output.Should().BeEmpty();
    }

    [Test]
    public void Sanitizer_Should_Handle_Whitespace()
    {
        var output = InputSanitizer.Sanitize("   ");
        output.Should().BeEmpty();
    }

    [Test]
    public void Sanitizer_Should_Encode_Special_Characters()
    {
        var input = "test & value";
        var output = InputSanitizer.Sanitize(input);
        
        // HTML encoding should convert & to &amp;
        output.Should().Contain("&amp;");
    }

    [Test]
    public void Email_Validator_Should_Accept_Valid_Emails()
    {
        InputSanitizer.IsValidEmail("test@example.com").Should().BeTrue();
        InputSanitizer.IsValidEmail("user.name@domain.co.uk").Should().BeTrue();
        InputSanitizer.IsValidEmail("test+tag@example.com").Should().BeTrue();
    }

    [Test]
    public void Email_Validator_Should_Reject_Invalid_Emails()
    {
        InputSanitizer.IsValidEmail("invalid").Should().BeFalse();
        InputSanitizer.IsValidEmail("invalid@").Should().BeFalse();
        InputSanitizer.IsValidEmail("@example.com").Should().BeFalse();
        InputSanitizer.IsValidEmail("test@").Should().BeFalse();
        InputSanitizer.IsValidEmail("").Should().BeFalse();
    }
}
