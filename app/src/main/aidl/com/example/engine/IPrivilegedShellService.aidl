package com.example.engine;

interface IPrivilegedShellService {
    String removeActiveAdmin(String component);
    String forceStopPackage(String packageName);
    String suspendPackageForUser(String packageName);
    String uninstallPackageForUser(String packageName);
    String disablePackageForUser(String packageName);
    String deleteFileAtPath(String absolutePath);
    void destroy();
}
