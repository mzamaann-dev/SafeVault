using Microsoft.AspNetCore.Mvc.Filters;
using SafeVault.Api.Security;
using System.Reflection;

namespace SafeVault.Api.Filters;

public class SanitizeInputFilter : IActionFilter
{
    public void OnActionExecuting(ActionExecutingContext context)
    {
        foreach (var arg in context.ActionArguments.Values)
        {
            SanitizeObject(arg);
        }
    }

    private static void SanitizeObject(object? obj)
    {
        if (obj == null) return;

        var type = obj.GetType();

        // Handle string parameters directly
        if (type == typeof(string))
        {
            // Strings are immutable, so we can't modify them directly
            // The filter will sanitize them when they're in object properties
            return;
        }

        foreach (var prop in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            if (!prop.CanRead || !prop.CanWrite) continue;
            if (prop.PropertyType != typeof(string)) continue;

            var value = prop.GetValue(obj) as string;
            if (value == null) continue;

            var sanitized = InputSanitizer.Sanitize(value);
            prop.SetValue(obj, sanitized);
        }
    }

    public void OnActionExecuted(ActionExecutedContext context) { }
}
