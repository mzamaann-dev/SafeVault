using FluentAssertions;
using NUnit.Framework;
using SafeVault.Api.Security;

namespace SafeVault.Tests.Security;

[TestFixture]
public class PasswordValidatorTests
{
    [Test]
    public void Valid_Password_Should_Pass()
    {
        var result = PasswordValidator.IsValid("ValidPass123!", out var error);
        result.Should().BeTrue();
        error.Should().BeEmpty();
    }

    [Test]
    public void Password_Too_Short_Should_Fail()
    {
        var result = PasswordValidator.IsValid("Short1!", out var error);
        result.Should().BeFalse();
        error.Should().Contain("at least 8 characters");
    }

    [Test]
    public void Password_Too_Long_Should_Fail()
    {
        var longPassword = new string('A', 129) + "1a!";
        var result = PasswordValidator.IsValid(longPassword, out var error);
        result.Should().BeFalse();
        error.Should().Contain("not exceed 128 characters");
    }

    [Test]
    public void Password_Without_Uppercase_Should_Fail()
    {
        var result = PasswordValidator.IsValid("lowercase123!", out var error);
        result.Should().BeFalse();
        error.Should().Contain("uppercase");
    }

    [Test]
    public void Password_Without_Lowercase_Should_Fail()
    {
        var result = PasswordValidator.IsValid("UPPERCASE123!", out var error);
        result.Should().BeFalse();
        error.Should().Contain("lowercase");
    }

    [Test]
    public void Password_Without_Digit_Should_Fail()
    {
        var result = PasswordValidator.IsValid("NoDigitsHere!", out var error);
        result.Should().BeFalse();
        error.Should().Contain("digit");
    }

    [Test]
    public void Password_Without_Special_Character_Should_Fail()
    {
        var result = PasswordValidator.IsValid("NoSpecial123", out var error);
        result.Should().BeFalse();
        error.Should().Contain("special character");
    }

    [Test]
    public void Empty_Password_Should_Fail()
    {
        var result = PasswordValidator.IsValid("", out var error);
        result.Should().BeFalse();
        error.Should().Contain("cannot be empty");
    }

    [Test]
    public void Null_Password_Should_Fail()
    {
        var result = PasswordValidator.IsValid(null!, out var error);
        result.Should().BeFalse();
        error.Should().Contain("cannot be empty");
    }

    [Test]
    public void Whitespace_Only_Password_Should_Fail()
    {
        var result = PasswordValidator.IsValid("   ", out var error);
        result.Should().BeFalse();
        error.Should().Contain("cannot be empty");
    }
}

