package com.villagev.studio.dbc.core;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public class BinaryManager {
    private static volatile boolean customBinariesMode = false;

    public static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }

    public static boolean isMac() {
        return System.getProperty("os.name", "").toLowerCase().contains("mac");
    }

    public static boolean isLinux() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("linux") || os.contains("nix") || os.contains("nux") || os.contains("bsd");
    }

    public static boolean isArm64() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        return arch.matches("^(aarch64|arm64|armv8.*)$");
    }

    public static boolean isX86_64() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        return arch.matches("^(x86_64|amd64|x64)$");
    }

    public static boolean isCustomBinariesNeeded() {
        return (isLinux() && !isX86_64()) || (isMac() && !isArm64());
    }

    public static boolean isCustomBinariesMode() {
        return customBinariesMode || isCustomBinariesNeeded();
    }

    public static void configureLibraryEnvironment(Map<String, String> env, File binariesDir) {
        if (env == null || binariesDir == null) {
            return;
        }
        StringBuilder libPaths = new StringBuilder();
        File libsDir = new File(binariesDir, "libs");
        File libDir = new File(binariesDir, "lib");
        File binDir = new File(binariesDir, "bin");
        if (libsDir.isDirectory()) {
            libPaths.append(libsDir.getAbsolutePath());
        }
        if (libDir.isDirectory()) {
            if (libPaths.length() > 0) {
                libPaths.append(File.pathSeparator);
            }
            libPaths.append(libDir.getAbsolutePath());
        }
        if (libPaths.length() == 0) {
            return;
        }
        String varName = isWindows() ? "PATH" : (isMac() ? "DYLD_FALLBACK_LIBRARY_PATH" : "LD_LIBRARY_PATH");
        String existing = env.get(varName);
        String combined = libPaths.toString();
        if (isWindows() && binDir.isDirectory()) {
            combined = binDir.getAbsolutePath() + File.pathSeparator + combined;
        }
        if (existing != null && !existing.isEmpty()) {
            combined = combined + File.pathSeparator + existing;
        }
        env.put(varName, combined);
    }

    public static File resolveBinariesDir(File preferredDir) {
        if (preferredDir == null) {
            preferredDir = new File("mariaDB_binaries");
        }
        if (canExecuteInDirectory(preferredDir)) {
            return preferredDir;
        }
        File userHomeDir = new File(System.getProperty("user.home", "."));
        File fallbackDir = new File(userHomeDir, ".dbc/mariaDB_binaries");
        System.out.println("\n[BinaryManager] NOTICE: Directory '" + preferredDir.getAbsolutePath()
                + "' does not permit binary execution (filesystem is mounted with noexec or NTFS permissions).");
        System.out.println("[BinaryManager] Relocating MariaDB engine binaries to: " + fallbackDir.getAbsolutePath());
        System.out.println(
                "[BinaryManager] Database tables will still be safely stored in the project's 'databases/' folder.\n");
        fallbackDir.mkdirs();
        return fallbackDir;
    }

    public static boolean canExecuteInDirectory(File dir) {
        if (isWindows()) {
            return true;
        }
        File testDir = dir != null ? dir.getAbsoluteFile() : new File(".").getAbsoluteFile();
        while (testDir != null && !testDir.exists()) {
            testDir = testDir.getParentFile();
        }
        if (testDir == null || !testDir.exists()) {
            return true;
        }
        File testScript = new File(testDir, ".dbc_exec_check_" + System.nanoTime() + ".sh");
        try {
            Files.writeString(testScript.toPath(), "#!/bin/sh\nexit 0\n");
            testScript.setExecutable(true, false);
            try {
                Set<PosixFilePermission> perms = Files.getPosixFilePermissions(testScript.toPath());
                Set<PosixFilePermission> newPerms = new HashSet<>(perms);
                newPerms.add(PosixFilePermission.OWNER_EXECUTE);
                Files.setPosixFilePermissions(testScript.toPath(), newPerms);
            } catch (Exception ignored) {
            }
            if (!testScript.canExecute()) {
                return false;
            }
            Process p = new ProcessBuilder(testScript.getAbsolutePath())
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            boolean finished = p.waitFor(2, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                return false;
            }
            return p.exitValue() == 0;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } finally {
            try {
                if (testScript.exists()) {
                    testScript.delete();
                }
            } catch (Exception ignored) {
            }
        }
    }

    public static boolean validateBinaries(File binariesDir) {
        if (binariesDir == null || !binariesDir.exists() || !binariesDir.isDirectory()) {
            return false;
        }
        File binDir = new File(binariesDir, "bin");
        if (!binDir.exists() || !binDir.isDirectory()) {
            return false;
        }
        String ext = isWindows() ? ".exe" : "";
        String[] candidates = { "mariadbd" + ext, "mysqld" + ext, "my_print_defaults" + ext };
        File testExe = null;
        for (String name : candidates) {
            File f = new File(binDir, name);
            if (f.exists()) {
                testExe = f;
                break;
            }
        }
        if (testExe == null) {
            return false;
        }
        ensureExecutablePermissions(binariesDir);
        try {
            ProcessBuilder pb = new ProcessBuilder(testExe.getAbsolutePath(), "--version");
            configureLibraryEnvironment(pb.environment(), binariesDir);
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            Process p = pb.start();
            boolean finished = p.waitFor(5, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                return false;
            }
            if (p.exitValue() != 0) {
                return false;
            }
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        if (isLinux()) {
            File shareDir = new File(binariesDir, "share");
            if (!shareDir.exists()) {
                return false;
            }
            boolean hasHelpTables = new File(shareDir, "fill_help_tables.sql").exists()
                    || new File(shareDir, "mysql/fill_help_tables.sql").exists()
                    || new File(shareDir, "mariadb/fill_help_tables.sql").exists();
            if (!hasHelpTables) {
                return false;
            }
            if (isCustomBinariesNeeded()) {
                boolean hasMysqlSubdir = new File(shareDir, "mysql/fill_help_tables.sql").exists();
                boolean hasSbinDaemon = new File(binariesDir, "sbin/mariadbd").exists()
                        || new File(binariesDir, "sbin/mysqld").exists();
                if (!hasMysqlSubdir || !hasSbinDaemon) {
                    return false;
                }
            }
        }
        return true;
    }

    public static synchronized boolean ensureBinaries(File binariesDir) {
        if (binariesDir == null) {
            return false;
        }
        if (validateBinaries(binariesDir)) {
            ensureExecutablePermissions(binariesDir);
            customBinariesMode = true;
            return true;
        }
        if (binariesDir.exists() && binariesDir.list() != null && binariesDir.list().length > 0) {
            System.out.println("[BinaryManager] Existing binaries in " + binariesDir.getName()
                    + " are invalid or incompatible. Cleaning up binaries folder...");
            cleanBinariesDir(binariesDir);
        }
        if (!isCustomBinariesNeeded()) {
            String osDir = isWindows() ? "winx64" : (isMac() ? "osx" : "linux");
            String classpathLocation = "ch/vorburger/mariadb4j/mariadb-11.4.5/" + osDir;
            try {
                System.out.println("[BinaryManager] Preparing bundled MariaDB engine...");
                binariesDir.mkdirs();
                ch.vorburger.mariadb4j.Util.extractFromClasspathToFile(classpathLocation, binariesDir);
                ensureExecutablePermissions(binariesDir);
                customBinariesMode = true;
                if (validateBinaries(binariesDir)) {
                    return true;
                }
                cleanBinariesDir(binariesDir);
            } catch (Exception e) {
                System.err.println("[BinaryManager] Warning: failed to extract bundled binaries: " + e.getMessage());
                cleanBinariesDir(binariesDir);
            }
        }
        if (isCustomBinariesNeeded()) {
            System.out.println("[BinaryManager] Detected " + System.getProperty("os.name") + " ("
                    + System.getProperty("os.arch") + ") — using native system MariaDB engine.");
        }
        System.out.println("[BinaryManager] Checking for system-installed MariaDB engine...");
        if (linkSystemMariaDB(binariesDir)) {
            ensureExecutablePermissions(binariesDir);
            customBinariesMode = true;
            System.out.println("[BinaryManager] Successfully configured native MariaDB from system!");
            return true;
        }
        if (!isWindows() && tryInstallSystemMariaDB(binariesDir)) {
            ensureExecutablePermissions(binariesDir);
            customBinariesMode = true;
            System.out.println("[BinaryManager] Successfully installed and configured MariaDB!");
            return true;
        }
        System.err.println("\n[BinaryManager] MariaDB engine was not found on this system.");
        if (isWindows()) {
            System.err.println(
                    "[BinaryManager] Please install MariaDB Server & Client or place binaries in 'mariaDB_binaries/'.\n");
        } else {
            System.err.println("[BinaryManager] To run Database Creator, please install MariaDB:");
            System.err.println("       sudo apt update && sudo apt install -y mariadb-server mariadb-client");
            System.err.println(
                    "[BinaryManager] Once installed, restart DBC. It will automatically detect and link the engine!\n");
        }
        return false;
    }

    public static void ensureExecutablePermissions(File binariesDir) {
        if (binariesDir == null || !binariesDir.exists()) {
            return;
        }
        File binDir = new File(binariesDir, "bin");
        File sbinDir = new File(binariesDir, "sbin");
        File libexecDir = new File(binariesDir, "libexec");
        File scriptsDir = new File(binariesDir, "scripts");
        if (!isWindows()) {
            File[] dirs = { binDir, sbinDir, libexecDir, scriptsDir };
            for (File dir : dirs) {
                if (dir.exists() && dir.isDirectory()) {
                    File[] files = dir.listFiles();
                    if (files != null) {
                        for (File f : files) {
                            if (f.isFile()) {
                                f.setExecutable(true, false);
                                f.setReadable(true, false);
                                try {
                                    Set<PosixFilePermission> perms = Files.getPosixFilePermissions(f.toPath());
                                    Set<PosixFilePermission> newPerms = new HashSet<>(perms);
                                    newPerms.add(PosixFilePermission.OWNER_EXECUTE);
                                    newPerms.add(PosixFilePermission.GROUP_EXECUTE);
                                    newPerms.add(PosixFilePermission.OTHERS_EXECUTE);
                                    Files.setPosixFilePermissions(f.toPath(), newPerms);
                                } catch (Exception ignored) {
                                }
                            }
                        }
                    }
                }
            }
        }
        String ext = isWindows() ? ".exe" : "";
        ensureAliasPair(binDir, "mariadbd" + ext, "mysqld" + ext);
        ensureAliasPair(binDir, "mariadb" + ext, "mysql" + ext);
        ensureAliasPair(binDir, "mariadb-dump" + ext, "mysqldump" + ext);
        ensureAliasPair(binDir, "mariadb-admin" + ext, "mysqladmin" + ext);

        if (!isWindows()) {
            File scriptInstall = new File(scriptsDir, "mariadb-install-db");
            File binInstall = new File(binDir, "mariadb-install-db");
            File sbinInstall = new File(sbinDir, "mariadb-install-db");
            if (scriptInstall.exists() && !binInstall.exists()) {
                safeLinkOrCopy(scriptInstall, binInstall);
            } else if (binInstall.exists() && !scriptInstall.exists()) {
                safeLinkOrCopy(binInstall, scriptInstall);
            }
            if (binInstall.exists() && !sbinInstall.exists()) {
                safeLinkOrCopy(binInstall, sbinInstall);
            }
            ensureAliasPair(binDir, "mariadb-install-db", "mysql_install_db");
            ensureAliasPair(scriptsDir, "mariadb-install-db", "mysql_install_db");
        }
    }

    private static void ensureAliasPair(File dir, String nameA, String nameB) {
        if (dir == null || !dir.isDirectory()) {
            return;
        }
        File fileA = new File(dir, nameA);
        File fileB = new File(dir, nameB);
        if (fileA.exists() && !fileB.exists()) {
            safeLinkOrCopy(fileA, fileB);
        } else if (fileB.exists() && !fileA.exists()) {
            safeLinkOrCopy(fileB, fileA);
        }
    }

    private static List<String> getSearchPaths() {
        if (isWindows()) {
            List<String> winPaths = new ArrayList<>();
            for (String envVar : new String[] { "ProgramFiles", "ProgramFiles(x86)" }) {
                String base = System.getenv(envVar);
                if (base == null || base.isBlank()) {
                    continue;
                }
                File baseDir = new File(base);
                if (baseDir.isDirectory()) {
                    File[] children = baseDir.listFiles();
                    if (children != null) {
                        Arrays.sort(children, Collections.reverseOrder());
                        for (File child : children) {
                            if (child.isDirectory() && child.getName().toLowerCase(Locale.ROOT).startsWith("mariadb")) {
                                File bin = new File(child, "bin");
                                if (bin.isDirectory()) {
                                    winPaths.add(bin.getAbsolutePath());
                                }
                            }
                        }
                    }
                    File mysqlRoot = new File(baseDir, "MySQL");
                    if (mysqlRoot.isDirectory()) {
                        File[] mysqlChildren = mysqlRoot.listFiles();
                        if (mysqlChildren != null) {
                            Arrays.sort(mysqlChildren, Collections.reverseOrder());
                            for (File child : mysqlChildren) {
                                if (child.isDirectory()
                                        && child.getName().toLowerCase(Locale.ROOT).startsWith("mysql server")) {
                                    File bin = new File(child, "bin");
                                    if (bin.isDirectory()) {
                                        winPaths.add(bin.getAbsolutePath());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for (String extra : new String[] { "C:\\xampp\\mysql\\bin", "C:\\wamp64\\bin\\mariadb",
                    "C:\\laragon\\bin\\mysql" }) {
                if (new File(extra).isDirectory()) {
                    winPaths.add(extra);
                }
            }
            return winPaths;
        }
        return Arrays.asList(
                "/usr/sbin", "/usr/bin", "/usr/libexec", "/usr/scripts",
                "/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin");
    }

    private static File findInSearchPaths(List<String> searchPaths, String... names) {
        for (String name : names) {
            for (String dir : searchPaths) {
                File f = new File(dir, name);
                if (f.isFile() && f.canExecute()) {
                    return f;
                }
            }
            File inPath = findExecutableInPath(name);
            if (inPath != null) {
                return inPath;
            }
        }
        return null;
    }

    private static boolean isMariadbShareDir(File dir) {
        if (dir == null || !dir.isDirectory()) {
            return false;
        }
        return new File(dir, "fill_help_tables.sql").exists()
                || new File(dir, "mysql_system_tables.sql").exists()
                || new File(dir, "maria_add_gis_sp_bootstrap.sql").exists()
                || new File(dir, "english/errmsg.sys").exists();
    }

    public static boolean linkSystemMariaDB(File binariesDir) {
        String ext = isWindows() ? ".exe" : "";
        List<String> searchPaths = getSearchPaths();
        File serverExe = findInSearchPaths(searchPaths, "mariadbd" + ext, "mysqld" + ext);
        if (serverExe == null) {
            return false;
        }
        File binDir = new File(binariesDir, "bin");
        File sbinDir = new File(binariesDir, "sbin");
        File libexecDir = new File(binariesDir, "libexec");
        File scriptsDir = new File(binariesDir, "scripts");
        File shareDir = new File(binariesDir, "share");
        File libDir = new File(binariesDir, "lib");
        binDir.mkdirs();
        sbinDir.mkdirs();
        libexecDir.mkdirs();
        scriptsDir.mkdirs();
        if (Files.isSymbolicLink(shareDir.toPath())) {
            try {
                Files.delete(shareDir.toPath());
            } catch (Exception ignored) {
            }
        }
        shareDir.mkdirs();
        safeLinkOrCopy(serverExe, new File(binDir, "mariadbd" + ext));
        safeLinkOrCopy(serverExe, new File(binDir, "mysqld" + ext));
        safeLinkOrCopy(serverExe, new File(sbinDir, "mariadbd" + ext));
        safeLinkOrCopy(serverExe, new File(sbinDir, "mysqld" + ext));
        safeLinkOrCopy(serverExe, new File(libexecDir, "mariadbd" + ext));
        safeLinkOrCopy(serverExe, new File(libexecDir, "mysqld" + ext));

        File printDefaults = findInSearchPaths(searchPaths, "my_print_defaults" + ext);
        if (printDefaults != null) {
            safeLinkOrCopy(printDefaults, new File(binDir, "my_print_defaults" + ext));
            safeLinkOrCopy(printDefaults, new File(sbinDir, "my_print_defaults" + ext));
            safeLinkOrCopy(printDefaults, new File(libexecDir, "my_print_defaults" + ext));
        }
        File admin = findInSearchPaths(searchPaths, "mariadb-admin" + ext, "mysqladmin" + ext);
        if (admin != null) {
            safeLinkOrCopy(admin, new File(binDir, "mysqladmin" + ext));
            safeLinkOrCopy(admin, new File(binDir, "mariadb-admin" + ext));
            safeLinkOrCopy(admin, new File(sbinDir, "mysqladmin" + ext));
            safeLinkOrCopy(admin, new File(sbinDir, "mariadb-admin" + ext));
        }
        File dump = findInSearchPaths(searchPaths, "mariadb-dump" + ext, "mysqldump" + ext);
        if (dump != null) {
            safeLinkOrCopy(dump, new File(binDir, "mysqldump" + ext));
            safeLinkOrCopy(dump, new File(binDir, "mariadb-dump" + ext));
        }
        File client = findInSearchPaths(searchPaths, "mariadb" + ext, "mysql" + ext);
        if (client != null) {
            safeLinkOrCopy(client, new File(binDir, "mariadb" + ext));
            safeLinkOrCopy(client, new File(binDir, "mysql" + ext));
        }
        File installDb = findInSearchPaths(searchPaths, "mariadb-install-db" + ext, "mysql_install_db" + ext);
        if (installDb != null) {
            safeLinkOrCopy(installDb, new File(scriptsDir, "mariadb-install-db" + ext));
            safeLinkOrCopy(installDb, new File(scriptsDir, "mysql_install_db" + ext));
            safeLinkOrCopy(installDb, new File(binDir, "mariadb-install-db" + ext));
            safeLinkOrCopy(installDb, new File(binDir, "mysql_install_db" + ext));
            safeLinkOrCopy(installDb, new File(sbinDir, "mariadb-install-db" + ext));
            safeLinkOrCopy(installDb, new File(sbinDir, "mysql_install_db" + ext));
        }
        File resolveip = findInSearchPaths(searchPaths, "resolveip" + ext);
        if (resolveip != null) {
            safeLinkOrCopy(resolveip, new File(binDir, "resolveip" + ext));
            safeLinkOrCopy(resolveip, new File(sbinDir, "resolveip" + ext));
        }
        File serverParent = serverExe.getParentFile() != null ? serverExe.getParentFile().getParentFile() : null;
        File helpTablesSource = null;
        List<String> shareCandidates = new ArrayList<>(Arrays.asList(
                "/usr/share/mysql", "/usr/share/mariadb", "/usr/local/share/mysql",
                "/usr/local/share/mariadb", "/opt/homebrew/share/mariadb", "/opt/homebrew/share/mysql"));
        if (serverParent != null) {
            File spShare = new File(serverParent, "share");
            shareCandidates.add(new File(spShare, "mysql").getAbsolutePath());
            shareCandidates.add(new File(spShare, "mariadb").getAbsolutePath());
            shareCandidates.add(spShare.getAbsolutePath());
        }
        for (String scPath : shareCandidates) {
            File candidate = new File(scPath);
            if (candidate.exists() && candidate.isDirectory()) {
                if (new File(candidate, "fill_help_tables.sql").exists()) {
                    helpTablesSource = candidate;
                    break;
                } else if (helpTablesSource == null && isMariadbShareDir(candidate)) {
                    helpTablesSource = candidate;
                }
            }
        }
        if (helpTablesSource != null) {
            File sysMysql = new File("/usr/share/mysql");
            File sysMariadb = new File("/usr/share/mariadb");
            safeLinkOrCopy(sysMysql.exists() ? sysMysql : helpTablesSource, new File(shareDir, "mysql"));
            safeLinkOrCopy(sysMariadb.exists() ? sysMariadb : helpTablesSource, new File(shareDir, "mariadb"));
            File[] files = helpTablesSource.listFiles();
            if (files != null) {
                for (File f : files) {
                    File target = new File(shareDir, f.getName());
                    if (!target.exists()) {
                        safeLinkOrCopy(f, target);
                    }
                }
            }
        }
        libDir.mkdirs();
        List<String> pluginCandidates = new ArrayList<>(Arrays.asList(
                "/usr/lib/mysql/plugin",
                "/usr/lib/mariadb/plugin",
                "/usr/lib/aarch64-linux-gnu/mariadb19/plugin",
                "/usr/lib/aarch64-linux-gnu/mariadb20/plugin",
                "/usr/lib/aarch64-linux-gnu/mysql/plugin",
                "/usr/lib/x86_64-linux-gnu/mariadb19/plugin",
                "/usr/lib/x86_64-linux-gnu/mariadb20/plugin",
                "/usr/lib/x86_64-linux-gnu/mysql/plugin",
                "/usr/lib64/mysql/plugin",
                "/usr/lib64/mariadb/plugin",
                "/usr/local/lib/mysql/plugin",
                "/opt/homebrew/lib/plugin"));
        if (serverParent != null) {
            pluginCandidates.add(new File(new File(serverParent, "lib"), "plugin").getAbsolutePath());
        }
        for (String pc : pluginCandidates) {
            File pcf = new File(pc);
            if (pcf.exists() && pcf.isDirectory()) {
                safeLinkOrCopy(pcf, new File(libDir, "plugin"));
                File libMysql = new File(libDir, "mysql");
                libMysql.mkdirs();
                safeLinkOrCopy(pcf, new File(libMysql, "plugin"));
                break;
            }
        }
        ensureExecutablePermissions(binariesDir);
        return validateBinaries(binariesDir);
    }

    private static boolean tryInstallSystemMariaDB(File binariesDir) {
        String autoInstall = System.getenv("DBC_AUTO_INSTALL_MARIADB");
        if (!"true".equalsIgnoreCase(autoInstall) && !"1".equals(autoInstall)) {
            return false;
        }
        if (isMac()) {
            File brew = findExecutable("brew", "/opt/homebrew/bin/brew", "/usr/local/bin/brew");
            if (brew != null) {
                try {
                    System.out.println("[BinaryManager] Installing MariaDB via Homebrew...");
                    Process p = new ProcessBuilder(brew.getAbsolutePath(), "install", "mariadb").inheritIO().start();
                    p.waitFor(5, TimeUnit.MINUTES);
                    return linkSystemMariaDB(binariesDir);
                } catch (Exception ignored) {
                }
            }
            return false;
        }
        if (!isLinux()) {
            return false;
        }
        try {
            Process whoami = new ProcessBuilder("id", "-u").start();
            String uid;
            try (InputStream in = whoami.getInputStream()) {
                uid = new String(in.readAllBytes()).trim();
            }
            whoami.waitFor();
            boolean isRoot = "0".equals(uid);
            String prefix = null;
            if (!isRoot) {
                File sudo = findExecutableInPath("sudo");
                if (sudo != null) {
                    Process testSudo = new ProcessBuilder("sudo", "-n", "true").start();
                    if (testSudo.waitFor(3, TimeUnit.SECONDS) && testSudo.exitValue() == 0) {
                        prefix = "sudo";
                    }
                }
                if (prefix == null) {
                    return false;
                }
            }
            if (findExecutableInPath("apt-get") != null) {
                System.out.println("[BinaryManager] Running apt-get to install mariadb-server and mariadb-client...");
                runPkgCmd(prefix, "apt-get", "update", "-qq");
                runPkgCmd(prefix, "apt-get", "install", "-y", "-qq", "mariadb-server", "mariadb-client");
            } else if (findExecutableInPath("dnf") != null) {
                System.out.println("[BinaryManager] Running dnf to install mariadb-server...");
                runPkgCmd(prefix, "dnf", "install", "-y", "mariadb-server", "mariadb");
            } else if (findExecutableInPath("yum") != null) {
                System.out.println("[BinaryManager] Running yum to install mariadb-server...");
                runPkgCmd(prefix, "yum", "install", "-y", "mariadb-server", "mariadb");
            } else if (findExecutableInPath("apk") != null) {
                System.out.println("[BinaryManager] Running apk to install mariadb...");
                runPkgCmd(prefix, "apk", "add", "--no-cache", "mariadb", "mariadb-client");
            } else if (findExecutableInPath("pacman") != null) {
                System.out.println("[BinaryManager] Running pacman to install mariadb...");
                runPkgCmd(prefix, "pacman", "-S", "--noconfirm", "mariadb");
            } else {
                return false;
            }
            return linkSystemMariaDB(binariesDir);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static void runPkgCmd(String sudoPrefix, String... args) throws Exception {
        java.util.List<String> cmd = new java.util.ArrayList<>();
        if (sudoPrefix != null) {
            cmd.add(sudoPrefix);
            cmd.add("-n");
        }
        java.util.Collections.addAll(cmd, args);
        Process p = new ProcessBuilder(cmd).inheritIO().start();
        p.waitFor(5, TimeUnit.MINUTES);
    }

    public static void cleanBinariesDir(File binariesDir) {
        if (binariesDir == null || !binariesDir.exists()) {
            return;
        }
        if (binariesDir.getName().equalsIgnoreCase("databases")) {
            System.err.println("[BinaryManager] CRITICAL SAFETY: Refusing to delete databases directory!");
            return;
        }
        File[] children = binariesDir.listFiles();
        if (children != null) {
            for (File child : children) {
                String childName = child.getName();
                if (childName.equalsIgnoreCase("databases") || childName.equals("\"")) {
                    continue;
                }
                deleteRecursively(child);
            }
        }
        binariesDir.mkdirs();
    }

    private static void deleteRecursively(File file) {
        if (Files.isSymbolicLink(file.toPath())) {
            try {
                Files.delete(file.toPath());
            } catch (Exception ignored) {
                file.delete();
            }
            return;
        }
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    deleteRecursively(child);
                }
            }
        }
        file.delete();
    }

    private static void safeLinkOrCopy(File source, File target) {
        try {
            if (target.getParentFile() != null && !target.getParentFile().exists()) {
                target.getParentFile().mkdirs();
            }
            if (target.exists() || Files.isSymbolicLink(target.toPath())) {
                Files.delete(target.toPath());
            }
            try {
                Files.createSymbolicLink(target.toPath(), source.toPath());
            } catch (Exception e) {
                if (source.isDirectory()) {
                    copyDirectory(source.toPath(), target.toPath());
                } else {
                    Files.copy(source.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
                }
            }
            target.setExecutable(true, false);
            target.setReadable(true, false);
        } catch (Exception e) {
            System.err.println(
                    "[BinaryManager] Warning: failed to link/copy " + source + " to " + target + ": " + e.getMessage());
        }
    }

    private static void copyDirectory(Path source, Path target) throws IOException {
        try (var stream = Files.walk(source)) {
            stream.forEach(src -> {
                try {
                    Path dest = target.resolve(source.relativize(src));
                    if (Files.isDirectory(src)) {
                        if (!Files.exists(dest)) {
                            Files.createDirectories(dest);
                        }
                    } else {
                        Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING);
                    }
                } catch (IOException ignored) {
                }
            });
        }
    }

    private static File findExecutable(String exeName, String... standardPaths) {
        for (String path : standardPaths) {
            File f = new File(path);
            if (f.exists() && f.canExecute()) {
                return f;
            }
        }
        return findExecutableInPath(exeName);
    }

    private static File findExecutableInPath(String exeName) {
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null) {
            String[] paths = pathEnv.split(File.pathSeparator);
            for (String p : paths) {
                File file = new File(p, exeName);
                if (file.exists() && file.canExecute()) {
                    return file;
                }
            }
        }
        return null;
    }
}
