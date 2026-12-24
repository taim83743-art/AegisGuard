package com.example.engine;

interface IPrivilegedShellService {
    String execCommand(String command);
    void destroy();
}
