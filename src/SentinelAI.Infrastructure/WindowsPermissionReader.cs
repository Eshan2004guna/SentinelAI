using System;
using System.Security.Principal;
using SentinelAI.Core;

namespace SentinelAI.Infrastructure;

public static class WindowsPermissionReader
{
    public static AdministrativeRole ReadCurrentRole()
    {
        if (!OperatingSystem.IsWindows()) return AdministrativeRole.Unavailable;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator)
                ? AdministrativeRole.AvailableInCurrentToken
                : AdministrativeRole.NotAvailableInCurrentToken;
        }
        catch (Exception ex) when (ex is SystemException)
        {
            return AdministrativeRole.Unavailable;
        }
    }
}
