package com.villagev.studio.dbc.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.URI;
import java.net.UnixDomainSocketAddress;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import com.villagev.studio.dbc.config.DatabaseConfig;

public class RedisEngine {
    public static final String EMBEDDED_REDIS_VERSION = "1.4.4";
    public static final String EMBEDDED_REDIS_GROUP_PATH = "com/github/codemonstur/embedded-redis/"
            + EMBEDDED_REDIS_VERSION;
    public static final String EMBEDDED_REDIS_JAR_NAME = "embedded-redis-" + EMBEDDED_REDIS_VERSION + ".jar";
    public static final String EMBEDDED_REDIS_SHA256 =
            "b56845f0a81aa0b6a0c32a309e69081ee7bdeadba9efff6374b0fe9af230db63";
    public static final String EMBEDDED_REDIS_URL =
            "https://repo1.maven.org/maven2/" + EMBEDDED_REDIS_GROUP_PATH + "/" + EMBEDDED_REDIS_JAR_NAME;

    private static final Pattern VERSION_PATTERN = Pattern.compile("\\bv=(\\d+)\\.");
    private static final Pattern SAFE_ACL_USER_PATTERN = Pattern.compile("^[a-zA-Z0-9_.-]+$");

    public record ServerCapabilities(boolean ok, int majorVersion, boolean supportsTls) {
    }

    public record RespReply(char type, String value) {
    }

    public static String escapeRedisConfString(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                case '\b' -> sb.append("\\b");
                case 0x07 -> sb.append("\\a");
                default -> {
                    if (c < 0x20 || c == 0x7F) {
                        sb.append(String.format("\\x%02x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    public static void configureLibraryEnvironment(Map<String, String> env, File binariesDir) {
        if (env == null) {
            return;
        }
        List<String> libPaths = new ArrayList<>();
        if (binariesDir != null) {
            File libsDir = new File(binariesDir, "libs");
            File libDir = new File(binariesDir, "lib");
            if (libsDir.isDirectory()) {
                libPaths.add(libsDir.getAbsolutePath());
            }
            if (libDir.isDirectory()) {
                libPaths.add(libDir.getAbsolutePath());
            }
        }
        if (BinaryManager.isMac()) {
            for (String macDir : new String[] {
                    "/opt/homebrew/opt/openssl@3/lib",
                    "/usr/local/opt/openssl@3/lib",
                    "/opt/local/lib" }) {
                if (new File(macDir).isDirectory()) {
                    libPaths.add(macDir);
                }
            }
        }
        if (libPaths.isEmpty()) {
            return;
        }
        String varName = BinaryManager.isWindows()
                ? "PATH"
                : (BinaryManager.isMac() ? "DYLD_FALLBACK_LIBRARY_PATH" : "LD_LIBRARY_PATH");
        String combined = String.join(File.pathSeparator, libPaths);
        String existing = env.get(varName);
        if (existing != null && !existing.isEmpty()) {
            combined = combined + File.pathSeparator + existing;
        }
        env.put(varName, combined);
    }

    private static List<String> platformEntryCandidates() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        if (BinaryManager.isWindows()) {
            String wow64 = System.getenv("PROCESSOR_ARCHITEW6432");
            String procArch = System.getenv("PROCESSOR_ARCHITECTURE");
            String[] checks = {
                    arch,
                    wow64 != null ? wow64.trim().toLowerCase(Locale.ROOT) : "",
                    procArch != null ? procArch.trim().toLowerCase(Locale.ROOT) : "" };
            for (String a : checks) {
                if (a.matches("^(amd64|x86_64|x64|aarch64|arm64|armv8.*)$")) {
                    return List.of("redis-server-5.0.14.1-windows-amd64.exe");
                }
            }
            return List.of();
        }
        if (BinaryManager.isMac()) {
            if (BinaryManager.isArm64()) {
                return List.of(
                        "redis-server-6.2.6-v5-darwin-arm64",
                        "redis-server-6.2.6-v5-darwin-amd64");
            }
            if (BinaryManager.isX86_64()) {
                return List.of("redis-server-6.2.6-v5-darwin-amd64");
            }
            return List.of();
        }
        if (BinaryManager.isLinux()) {
            if (BinaryManager.isX86_64()) {
                return List.of("redis-server-6.2.6-v5-linux-amd64");
            }
            if (BinaryManager.isArm64()) {
                return List.of("redis-server-6.2.7-linux-arm64");
            }
            if (arch.matches("^(i386|i486|i586|i686|x86)$")) {
                return List.of("redis-server-6.2.7-linux-386");
            }
        }
        return List.of();
    }

    public static File resolveBinariesDir(File preferredDir) {
        if (preferredDir == null) {
            preferredDir = new File("redis_binaries");
        }
        if (BinaryManager.canExecuteInDirectory(preferredDir)) {
            return preferredDir;
        }
        File fallback = new File(System.getProperty("user.home", "."), ".dbc/redis_binaries");
        System.out.println("\n[RedisEngine] NOTICE: Directory '" + preferredDir.getAbsolutePath()
                + "' does not permit binary execution.");
        System.out.println("[RedisEngine] Relocating Redis/Valkey binaries to: " + fallback.getAbsolutePath() + "\n");
        fallback.mkdirs();
        return fallback;
    }

    public static File findServerExe(File binariesDir, String preferredEngine) {
        if (binariesDir == null || !binariesDir.isDirectory()) {
            return null;
        }
        File binDir = new File(binariesDir, "bin");
        if (!binDir.isDirectory()) {
            return null;
        }
        String ext = BinaryManager.isWindows() ? ".exe" : "";
        String[] order = "valkey".equalsIgnoreCase(preferredEngine)
                ? new String[] { "valkey-server" + ext, "redis-server" + ext }
                : new String[] { "redis-server" + ext, "valkey-server" + ext };
        for (String name : order) {
            File candidate = new File(binDir, name);
            if (candidate.isFile() && (BinaryManager.isWindows() || candidate.canExecute())) {
                return candidate;
            }
        }
        return null;
    }

    public static ServerCapabilities detectServerCapabilities(File serverExe) {
        return detectServerCapabilities(serverExe, null);
    }

    public static ServerCapabilities detectServerCapabilities(File serverExe, File binariesDir) {
        if (serverExe == null || !serverExe.isFile()) {
            return new ServerCapabilities(false, 0, false);
        }
        File effBinDir = binariesDir;
        if (effBinDir == null && serverExe.getParentFile() != null
                && "bin".equals(serverExe.getParentFile().getName())) {
            effBinDir = serverExe.getParentFile().getParentFile();
        }
        int major = 6;
        try {
            ProcessBuilder vpb = new ProcessBuilder(serverExe.getAbsolutePath(), "--version")
                    .redirectErrorStream(true);
            configureLibraryEnvironment(vpb.environment(), effBinDir);
            Process p = vpb.start();
            byte[] data = readProcessOutputCapped(p.getInputStream(), 16384);
            if (!p.waitFor(5, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return new ServerCapabilities(false, 0, false);
            }
            if (p.exitValue() != 0) {
                return new ServerCapabilities(false, 0, false);
            }
            String out = new String(data, StandardCharsets.UTF_8);
            Matcher m = VERSION_PATTERN.matcher(out);
            if (m.find()) {
                major = Integer.parseInt(m.group(1));
            }
        } catch (Exception e) {
            return new ServerCapabilities(false, 0, false);
        }

        boolean supportsTls = false;
        if (major >= 6) {
            try {
                ProcessBuilder ppb = new ProcessBuilder(
                        serverExe.getAbsolutePath(), "--tls-port", "0", "--dbc-probe-stop")
                        .redirectErrorStream(true);
                configureLibraryEnvironment(ppb.environment(), effBinDir);
                Process hp = ppb.start();
                List<ProcessHandle> probeDescendants = hp.descendants().toList();
                byte[] hdata = readProcessOutputCapped(hp.getInputStream(), 32768);
                if (!hp.waitFor(5, TimeUnit.SECONDS)) {
                    hp.destroyForcibly();
                }
                for (ProcessHandle ph : probeDescendants) {
                    if (ph.isAlive()) {
                        try {
                            ph.onExit().get(3, TimeUnit.SECONDS);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        } catch (Exception ignored) {
                        }
                        if (ph.isAlive()) {
                            ph.destroyForcibly();
                        }
                    }
                }
                String probeLower = new String(hdata, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
                supportsTls = probeLower.contains("dbc-probe-stop") && !probeLower.contains("tls is not supported");
            } catch (Exception ignored) {
            }
        }
        return new ServerCapabilities(true, major, supportsTls);
    }

    private static void pruneInvalidBinaries(File binariesDir) {
        if (binariesDir == null || !binariesDir.isDirectory()
                || "databases".equalsIgnoreCase(binariesDir.getName())) {
            return;
        }
        File binDir = new File(binariesDir, "bin");
        if (!binDir.isDirectory()) {
            return;
        }
        String ext = BinaryManager.isWindows() ? ".exe" : "";
        for (String name : new String[] { "valkey-server" + ext, "redis-server" + ext }) {
            File candidate = new File(binDir, name);
            if (Files.exists(candidate.toPath()) || Files.isSymbolicLink(candidate.toPath())) {
                ServerCapabilities caps = detectServerCapabilities(candidate, binariesDir);
                if (!caps.ok()) {
                    try {
                        Files.deleteIfExists(candidate.toPath());
                    } catch (IOException ignored) {
                    }
                }
            }
        }
    }

    private static byte[] readProcessOutputCapped(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) != -1) {
            if (out.size() < maxBytes) {
                out.write(buf, 0, Math.min(n, maxBytes - out.size()));
            }
        }
        return out.toByteArray();
    }

    private static boolean validateBinaries(File binariesDir, boolean requireTls) {
        File exe = findServerExe(binariesDir, "redis");
        if (exe == null) {
            return false;
        }
        ServerCapabilities caps = detectServerCapabilities(exe, binariesDir);
        return caps.ok() && (!requireTls || caps.supportsTls());
    }

    public static synchronized boolean ensureBinaries(File binariesDir, boolean requireTls, String preferredEngine) {
        if (binariesDir == null) {
            return false;
        }
        pruneInvalidBinaries(binariesDir);
        File existing = findServerExe(binariesDir, preferredEngine);
        if (existing != null) {
            ServerCapabilities caps = detectServerCapabilities(existing, binariesDir);
            if (caps.ok() && (!requireTls || caps.supportsTls())) {
                return true;
            }
        }

        System.out.println("[RedisEngine] Checking for system-installed Valkey/Redis server...");
        if (linkSystemRedis(binariesDir, requireTls)) {
            System.out.println("[RedisEngine] Successfully linked native Valkey/Redis engine from system!");
            return true;
        }

        if (tryInstallSystemRedis(binariesDir, requireTls)) {
            System.out.println("[RedisEngine] Successfully installed and linked Valkey/Redis engine!");
            return true;
        }

        if (requireTls && BinaryManager.isWindows()) {
            System.err.println("[RedisEngine] TLS is enabled for this Redis/Valkey database, but the portable "
                    + "Windows Redis 5.0 binary is built without TLS support.");
            System.err.println("[RedisEngine] Install a TLS-capable Valkey or Redis 6+ binary on Windows "
                    + "or set ssl = false.");
            return false;
        }

        File fallbackDir = new File(System.getProperty("user.home", "."), ".dbc/redis_binaries");
        if (!binariesDir.toPath().toAbsolutePath().normalize()
                .equals(fallbackDir.toPath().toAbsolutePath().normalize())
                && validateBinaries(fallbackDir, requireTls)) {
            File srcExe = findServerExe(fallbackDir, preferredEngine);
            if (srcExe != null) {
                File destDir = new File(binariesDir, "bin");
                destDir.mkdirs();
                Path destExe = destDir.toPath().resolve(srcExe.getName());
                Path tmpExe = null;
                try {
                    tmpExe = Files.createTempFile(destDir.toPath(), ".redis_tmp_", "");
                    Files.copy(srcExe.toPath(), tmpExe, StandardCopyOption.REPLACE_EXISTING);
                    chmodOwnerExecIfRegular(tmpExe);
                    Files.deleteIfExists(destExe);
                    Files.move(tmpExe, destExe, StandardCopyOption.REPLACE_EXISTING);
                    if (validateBinaries(binariesDir, requireTls)) {
                        cachePortableBinary(binariesDir, destExe);
                        return true;
                    }
                } catch (IOException ignored) {
                } finally {
                    if (tmpExe != null) {
                        try {
                            Files.deleteIfExists(tmpExe);
                        } catch (IOException ignored) {
                        }
                    }
                }
            }
        }

        if (downloadPortableRedis(binariesDir, requireTls)) {
            return validateBinaries(binariesDir, requireTls);
        }

        if (requireTls) {
            System.err.println("[RedisEngine] TLS is enabled for this Redis/Valkey database, but no TLS-capable "
                    + "valkey-server/redis-server was found.");
            System.err.println("[RedisEngine] Install Valkey or Redis with TLS support or set ssl = false.");
        } else {
            System.err.println("[RedisEngine] Redis/Valkey server binary was not found and could not be prepared.");
        }
        return false;
    }

    private static List<String> getSearchPaths() {
        List<String> paths = new ArrayList<>();
        if (BinaryManager.isWindows()) {
            for (String envVar : new String[] { "ProgramFiles", "ProgramFiles(x86)" }) {
                String base = System.getenv(envVar);
                if (base == null || base.isBlank()) {
                    continue;
                }
                for (String sub : new String[] { "Valkey", "Redis" }) {
                    File d = new File(base, sub);
                    if (d.isDirectory()) {
                        paths.add(d.getAbsolutePath());
                        File bin = new File(d, "bin");
                        if (bin.isDirectory()) {
                            paths.add(bin.getAbsolutePath());
                        }
                    }
                }
            }
            String home = System.getProperty("user.home", ".");
            for (String extra : new String[] {
                    home + "\\scoop\\apps\\valkey\\current",
                    home + "\\scoop\\apps\\redis\\current",
                    "C:\\ProgramData\\chocolatey\\bin" }) {
                if (new File(extra).isDirectory()) {
                    paths.add(extra);
                }
            }
            return paths;
        }
        return List.of(
                "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
                "/opt/homebrew/bin", "/opt/homebrew/sbin");
    }

    private static File findExe(String name, List<String> searchPaths) {
        for (String dir : searchPaths) {
            File candidate = new File(dir, name);
            if (candidate.isFile() && (BinaryManager.isWindows() || candidate.canExecute())) {
                return candidate;
            }
        }
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null) {
            for (String dir : pathEnv.split(Pattern.quote(File.pathSeparator))) {
                File candidate = new File(dir, name);
                if (candidate.isFile() && (BinaryManager.isWindows() || candidate.canExecute())) {
                    return candidate;
                }
            }
        }
        return null;
    }

    private static boolean linkSystemRedis(File binariesDir, boolean requireTls) {
        String ext = BinaryManager.isWindows() ? ".exe" : "";
        List<String> searchPaths = getSearchPaths();
        File binDir = new File(binariesDir, "bin");
        boolean linkedValid = false;

        for (String serverName : new String[] { "valkey-server" + ext, "redis-server" + ext }) {
            File found = findExe(serverName, searchPaths);
            if (found == null) {
                continue;
            }
            ServerCapabilities caps = detectServerCapabilities(found);
            if (!caps.ok() || (requireTls && !caps.supportsTls())) {
                continue;
            }
            binDir.mkdirs();
            safeLinkOrCopy(found, new File(binDir, serverName));
            linkedValid = true;
        }

        for (String cliName : new String[] { "valkey-cli" + ext, "redis-cli" + ext }) {
            File found = findExe(cliName, searchPaths);
            if (found != null) {
                binDir.mkdirs();
                safeLinkOrCopy(found, new File(binDir, cliName));
            }
        }
        return linkedValid;
    }

    private static void safeLinkOrCopy(File src, File dst) {
        try {
            if (dst.getParentFile() != null) {
                dst.getParentFile().mkdirs();
            }
            if (Files.exists(dst.toPath()) || Files.isSymbolicLink(dst.toPath())) {
                Files.delete(dst.toPath());
            }
            if (BinaryManager.isWindows()) {
                Files.copy(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
                return;
            }
            try {
                Files.createSymbolicLink(dst.toPath(), src.toPath());
            } catch (Exception e) {
                Files.copy(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
                chmodOwnerExecIfRegular(dst.toPath());
            }
        } catch (Exception e) {
            System.err.println("[RedisEngine] Warning: failed to link/copy " + src + ": " + e.getMessage());
        }
    }

    private static void chmodOwnerExecIfRegular(Path p) {
        if (BinaryManager.isWindows() || Files.isSymbolicLink(p) || !Files.isRegularFile(p)) {
            return;
        }
        try {
            if (p.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(p, EnumSet.of(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE,
                        PosixFilePermission.OWNER_EXECUTE));
            } else {
                File f = p.toFile();
                f.setReadable(false, false);
                f.setReadable(true, true);
                f.setWritable(false, false);
                f.setWritable(true, true);
                f.setExecutable(false, false);
                f.setExecutable(true, true);
            }
        } catch (Exception ignored) {
        }
    }

    private static boolean tryInstallSystemRedis(File binariesDir, boolean requireTls) {
        String envVal = System.getenv("DBC_AUTO_INSTALL_REDIS");
        if (envVal == null || envVal.isBlank()) {
            envVal = System.getenv("DBC_AUTO_INSTALL_MARIADB");
        }
        if (envVal == null || envVal.isBlank()) {
            envVal = System.getenv("DBC_AUTO_INSTALL");
        }
        if (envVal == null || (!"1".equals(envVal.trim()) && !"true".equalsIgnoreCase(envVal.trim()))) {
            return false;
        }

        if (BinaryManager.isMac()) {
            File brew = findExe("brew", List.of("/opt/homebrew/bin", "/usr/local/bin"));
            if (brew != null) {
                for (String pkg : new String[] { "valkey", "redis" }) {
                    try {
                        System.out.println("[RedisEngine] Installing " + pkg + " via Homebrew...");
                        Process p = new ProcessBuilder(brew.getAbsolutePath(), "install", pkg).inheritIO().start();
                        p.waitFor(5, TimeUnit.MINUTES);
                        if (linkSystemRedis(binariesDir, requireTls)) {
                            return true;
                        }
                    } catch (Exception ignored) {
                    }
                }
            }
            return false;
        }
        if (!BinaryManager.isLinux()) {
            return false;
        }

        try {
            Process idProc = new ProcessBuilder("id", "-u").start();
            String uid = new String(readProcessOutputCapped(idProc.getInputStream(), 64), StandardCharsets.UTF_8).trim();
            idProc.waitFor(3, TimeUnit.SECONDS);
            boolean isRoot = "0".equals(uid);
            List<String> prefix = new ArrayList<>();
            if (!isRoot) {
                if (findExe("sudo", List.of("/usr/bin", "/bin")) != null) {
                    Process sudoTest = new ProcessBuilder("sudo", "-n", "true").start();
                    if (sudoTest.waitFor(3, TimeUnit.SECONDS) && sudoTest.exitValue() == 0) {
                        prefix.add("sudo");
                        prefix.add("-n");
                    }
                }
                if (prefix.isEmpty()) {
                    return false;
                }
            }

            if (findExe("apt-get", List.of("/usr/bin")) != null) {
                runPkg(prefix, "apt-get", "update", "-qq");
                for (String pkg : new String[] { "valkey", "redis-server" }) {
                    runPkg(prefix, "apt-get", "install", "-y", "-qq", pkg);
                    if (linkSystemRedis(binariesDir, requireTls)) {
                        return true;
                    }
                }
            } else if (findExe("dnf", List.of("/usr/bin")) != null) {
                for (String pkg : new String[] { "valkey", "redis" }) {
                    runPkg(prefix, "dnf", "install", "-y", pkg);
                    if (linkSystemRedis(binariesDir, requireTls)) {
                        return true;
                    }
                }
            } else if (findExe("yum", List.of("/usr/bin")) != null) {
                for (String pkg : new String[] { "valkey", "redis" }) {
                    runPkg(prefix, "yum", "install", "-y", pkg);
                    if (linkSystemRedis(binariesDir, requireTls)) {
                        return true;
                    }
                }
            } else if (findExe("apk", List.of("/sbin", "/usr/sbin")) != null) {
                for (String pkg : new String[] { "valkey", "redis" }) {
                    runPkg(prefix, "apk", "add", "--no-cache", pkg);
                    if (linkSystemRedis(binariesDir, requireTls)) {
                        return true;
                    }
                }
            } else if (findExe("pacman", List.of("/usr/bin")) != null) {
                for (String pkg : new String[] { "valkey", "redis" }) {
                    runPkg(prefix, "pacman", "-S", "--noconfirm", pkg);
                    if (linkSystemRedis(binariesDir, requireTls)) {
                        return true;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static void runPkg(List<String> prefix, String... args) throws Exception {
        List<String> cmd = new ArrayList<>(prefix);
        for (String arg : args) {
            cmd.add(arg);
        }
        Process p = new ProcessBuilder(cmd).inheritIO().start();
        p.waitFor(5, TimeUnit.MINUTES);
    }

    private static boolean verifySha256(Path file, String expectedHex) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream in = Files.newInputStream(file)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) != -1) {
                    md.update(buf, 0, n);
                }
            }
            return HexFormat.of().formatHex(md.digest()).equalsIgnoreCase(expectedHex);
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean downloadPortableRedis(File binariesDir, boolean requireTls) {
        List<String> candidates = platformEntryCandidates();
        if (candidates.isEmpty()) {
            return false;
        }

        Path m2Jar = Path.of(System.getProperty("user.home", "."),
                ".m2", "repository", "com", "github", "codemonstur",
                "embedded-redis", EMBEDDED_REDIS_VERSION, EMBEDDED_REDIS_JAR_NAME);
        Path tmpJar = null;
        try {
            System.out.println("[RedisEngine] Preparing portable Redis engine...");
            Path jarPath;
            if (Files.isRegularFile(m2Jar) && verifySha256(m2Jar, EMBEDDED_REDIS_SHA256)) {
                jarPath = m2Jar;
            } else {
                System.out.println("[RedisEngine] Downloading portable Redis bundle (" + EMBEDDED_REDIS_VERSION + ")...");
                tmpJar = Files.createTempFile("dbc_redis_", ".jar");
                HttpClient client = HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(30))
                        .followRedirects(HttpClient.Redirect.NORMAL)
                        .build();
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create(EMBEDDED_REDIS_URL))
                        .timeout(Duration.ofSeconds(120))
                        .header("User-Agent", "DBC-RedisEngine")
                        .GET()
                        .build();
                HttpResponse<Path> resp = client.send(req, HttpResponse.BodyHandlers.ofFile(tmpJar));
                if (resp.statusCode() != 200) {
                    throw new IOException("HTTP " + resp.statusCode() + " downloading " + EMBEDDED_REDIS_JAR_NAME);
                }
                if (!verifySha256(tmpJar, EMBEDDED_REDIS_SHA256)) {
                    throw new SecurityException("SHA-256 checksum mismatch for " + EMBEDDED_REDIS_JAR_NAME);
                }
                jarPath = tmpJar;
            }

            File binDir = new File(binariesDir, "bin");
            binDir.mkdirs();
            String ext = BinaryManager.isWindows() ? ".exe" : "";
            Path destExe = binDir.toPath().resolve("redis-server" + ext);

            try (ZipFile zf = new ZipFile(jarPath.toFile())) {
                for (String entryName : candidates) {
                    ZipEntry entry = zf.getEntry(entryName);
                    if (entry == null) {
                        continue;
                    }
                    Path tmpExe = Files.createTempFile(binDir.toPath(), ".redis_extract_", "");
                    try {
                        try (InputStream in = zf.getInputStream(entry)) {
                            Files.copy(in, tmpExe, StandardCopyOption.REPLACE_EXISTING);
                        }
                        chmodOwnerExecIfRegular(tmpExe);
                        Files.deleteIfExists(destExe);
                        Files.move(tmpExe, destExe, StandardCopyOption.REPLACE_EXISTING);
                    } finally {
                        try {
                            Files.deleteIfExists(tmpExe);
                        } catch (IOException ignored) {
                        }
                    }

                    if (validateBinaries(binariesDir, requireTls)) {
                        cachePortableBinary(binariesDir, destExe);
                        return true;
                    }
                    try {
                        Files.deleteIfExists(destExe);
                    } catch (IOException ignored) {
                    }
                }
            }

            if (BinaryManager.isMac()) {
                System.err.println("[RedisEngine] Hint: On macOS, install Valkey/Redis or OpenSSL 3 "
                        + "(e.g. 'brew install valkey' or 'brew install openssl@3').");
            } else if (BinaryManager.isLinux()) {
                System.err.println("[RedisEngine] Hint: On Linux, the portable Redis 6.2 x86_64 binary requires "
                        + "OpenSSL 3 (libssl.so.3/libcrypto.so.3) or install 'valkey'/'redis-server'.");
            }
            return false;
        } catch (Exception e) {
            System.err.println("[RedisEngine] Warning: failed to prepare portable Redis binary: " + e.getMessage());
            return false;
        } finally {
            if (tmpJar != null) {
                try {
                    Files.deleteIfExists(tmpJar);
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static void cachePortableBinary(File binariesDir, Path srcExe) {
        Path cacheRoot = Path.of(System.getProperty("user.home", "."), ".dbc", "redis_binaries");
        try {
            if (Files.isSymbolicLink(cacheRoot)
                    || binariesDir.toPath().toAbsolutePath().normalize()
                            .equals(cacheRoot.toAbsolutePath().normalize())) {
                return;
            }
            Path cacheBin = cacheRoot.resolve("bin");
            Files.createDirectories(cacheBin);
            SecurityUtils.secureDirectory(cacheRoot);
            SecurityUtils.secureDirectory(cacheBin);
            Path tmpExe = Files.createTempFile(cacheBin, ".redis_cache_", "");
            try {
                Files.copy(srcExe, tmpExe, StandardCopyOption.REPLACE_EXISTING);
                chmodOwnerExecIfRegular(tmpExe);
                Files.move(tmpExe, cacheBin.resolve(srcExe.getFileName()), StandardCopyOption.REPLACE_EXISTING);
            } finally {
                try {
                    Files.deleteIfExists(tmpExe);
                } catch (IOException ignored) {
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static void appendEscapedRedisConfChars(Appendable out, char[] chars) throws IOException {
        if (chars == null) {
            return;
        }
        for (char c : chars) {
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '"' -> out.append("\\\"");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                case '\b' -> out.append("\\b");
                case 0x07 -> out.append("\\a");
                default -> {
                    if (c < 0x20 || c == 0x7F) {
                        out.append(String.format("\\x%02x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
    }

    public static void validateAclUsername(DatabaseConfig config, int majorVersion) {
        String username = config.getUsername() != null ? config.getUsername().trim() : "default";
        if (username.isEmpty()) {
            username = "default";
        }
        boolean isDefaultUser = "default".equalsIgnoreCase(username);
        if (majorVersion >= 6 && !isDefaultUser && !SAFE_ACL_USER_PATTERN.matcher(username).matches()) {
            throw new IllegalArgumentException("Invalid Redis/Valkey ACL username: '" + username + "'");
        }
    }

    private static String normConfPath(Path path) {
        String s = path.toAbsolutePath().normalize().toString();
        return BinaryManager.isWindows() ? s.replace('\\', '/') : s;
    }

    private static List<String> buildBaseConfLines(
            Path dataDir,
            DatabaseConfig config,
            Path socketPath,
            TlsManager.TlsBundle tlsBundle,
            boolean allowUnprotectedWildcard) {
        String bindIp = DatabaseManager.normalizeBindAddress(config.getIp());
        String protectedMode = (allowUnprotectedWildcard && "%".equals(bindIp)) ? "no" : "yes";
        List<String> lines = new ArrayList<>();
        lines.add("daemonize no");
        lines.add("protected-mode " + protectedMode);
        if (!bindIp.isEmpty() && !"%".equals(bindIp)) {
            lines.add("bind \"" + escapeRedisConfString(bindIp) + "\"");
        }

        if (config.isSsl() && tlsBundle != null) {
            StringBuilder protoSb = new StringBuilder();
            for (String token : tlsBundle.tlsVersion().split(",")) {
                String clean = token.trim();
                if (!clean.isEmpty()) {
                    if (protoSb.length() > 0) {
                        protoSb.append(' ');
                    }
                    protoSb.append(clean);
                }
            }
            lines.add("port 0");
            lines.add("tls-port " + config.getPort());
            lines.add("tls-ca-cert-file \"" + escapeRedisConfString(normConfPath(tlsBundle.caPath())) + "\"");
            lines.add("tls-cert-file \"" + escapeRedisConfString(normConfPath(tlsBundle.serverCertPath())) + "\"");
            lines.add("tls-key-file \"" + escapeRedisConfString(normConfPath(tlsBundle.serverKeyPath())) + "\"");
            if (protoSb.length() > 0) {
                lines.add("tls-protocols \"" + escapeRedisConfString(protoSb.toString()) + "\"");
            }
            lines.add("tls-auth-clients " + (config.isRequireX509() ? "yes" : "no"));
        } else {
            lines.add("port " + config.getPort());
        }

        if (!BinaryManager.isWindows() && socketPath != null) {
            lines.add("unixsocket \""
                    + escapeRedisConfString(socketPath.toAbsolutePath().normalize().toString()) + "\"");
            lines.add("unixsocketperm 700");
        }

        Path resolvedData = dataDir.toAbsolutePath().normalize();
        Path pidFile = resolvedData.resolve("redis.pid");
        lines.add("dir \"" + escapeRedisConfString(normConfPath(resolvedData)) + "\"");
        lines.add("dbfilename \"dump.rdb\"");
        lines.add("pidfile \"" + escapeRedisConfString(normConfPath(pidFile)) + "\"");
        lines.add("save 3600 1");
        lines.add("save 300 100");
        lines.add("save 60 10000");
        lines.add("rdbcompression yes");
        lines.add("rdbchecksum yes");
        return lines;
    }

    public static void writeRedisConf(
            Path confPath,
            Path dataDir,
            DatabaseConfig config,
            Path socketPath,
            TlsManager.TlsBundle tlsBundle,
            int majorVersion) throws Exception {
        List<String> lines = buildBaseConfLines(dataDir, config, socketPath, tlsBundle, false);
        lines.add("# Authentication credentials are supplied in-memory by Database Creator");
        if (majorVersion >= 6 && !BinaryManager.isWindows()) {
            lines.add("user default off resetpass");
        }

        if (confPath.getParent() != null) {
            Files.createDirectories(confPath.getParent());
        }
        String content = String.join("\n", lines) + "\n";
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        if (confPath.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.deleteIfExists(confPath);
            Set<PosixFilePermission> perms = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE);
            try (OutputStream out = Files.newOutputStream(confPath,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                out.write(bytes);
            }
            Files.setPosixFilePermissions(confPath, perms);
        } else {
            Files.write(confPath, bytes,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
            SecurityUtils.secureFile(confPath);
        }
    }

    public static void writeRuntimeRedisConf(
            Appendable out,
            Path dataDir,
            DatabaseConfig config,
            Path socketPath,
            TlsManager.TlsBundle tlsBundle,
            int majorVersion) throws IOException {
        validateAclUsername(config, majorVersion);
        char[] passwordChars = config.getPassword() != null ? config.getPassword() : new char[0];
        List<String> baseLines = buildBaseConfLines(dataDir, config, socketPath, tlsBundle, passwordChars.length == 0);
        for (String line : baseLines) {
            out.append(line).append('\n');
        }

        String username = config.getUsername() != null ? config.getUsername().trim() : "default";
        if (username.isEmpty()) {
            username = "default";
        }
        boolean isDefaultUser = "default".equalsIgnoreCase(username);

        if (majorVersion >= 6) {
            if (isDefaultUser) {
                out.append("user default on resetpass ");
            } else {
                out.append("user default off resetpass\n");
                out.append("user ").append(username).append(" on resetpass ");
            }
            if (passwordChars.length > 0) {
                out.append("\">");
                appendEscapedRedisConfChars(out, passwordChars);
                out.append("\"");
            } else {
                out.append("nopass");
            }
            out.append(" ~* +@all\n");
        } else {
            if (!isDefaultUser) {
                System.err.println("[RedisEngine] WARNING: Redis " + majorVersion
                        + ".x does not support ACL users; falling back to single 'requirepass' password (username '"
                        + username + "' ignored).");
            }
            if (passwordChars.length > 0) {
                out.append("requirepass \"");
                appendEscapedRedisConfChars(out, passwordChars);
                out.append("\"\n");
            }
        }
    }

    private static byte[] encodeRespCommand(String... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            out.write(("*" + parts.length + "\r\n").getBytes(StandardCharsets.US_ASCII));
            for (String part : parts) {
                byte[] raw = part.getBytes(StandardCharsets.UTF_8);
                out.write(("$" + raw.length + "\r\n").getBytes(StandardCharsets.US_ASCII));
                out.write(raw);
                out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
        return out.toByteArray();
    }

    private interface RespTransport extends AutoCloseable {
        void writeAll(byte[] data) throws IOException;

        int readSome(byte[] buf) throws IOException;

        @Override
        void close();
    }

    private static final class StreamRespTransport implements RespTransport {
        private final Socket socket;
        private final InputStream in;
        private final OutputStream out;

        StreamRespTransport(Socket socket) throws IOException {
            this.socket = socket;
            this.in = new BufferedInputStream(socket.getInputStream());
            this.out = socket.getOutputStream();
        }

        @Override
        public void writeAll(byte[] data) throws IOException {
            out.write(data);
            out.flush();
        }

        @Override
        public int readSome(byte[] buf) throws IOException {
            return in.read(buf);
        }

        @Override
        public void close() {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static final class UnixChannelRespTransport implements RespTransport {
        private final SocketChannel channel;
        private final Selector selector;
        private final int timeoutMs;

        UnixChannelRespTransport(Path socketPath, int timeoutMs) throws IOException {
            this.timeoutMs = Math.max(100, timeoutMs);
            this.selector = Selector.open();
            this.channel = SocketChannel.open(StandardProtocolFamily.UNIX);
            try {
                this.channel.configureBlocking(false);
                boolean connected = this.channel.connect(UnixDomainSocketAddress.of(socketPath));
                if (!connected) {
                    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(this.timeoutMs);
                    SelectionKey key = this.channel.register(this.selector, SelectionKey.OP_CONNECT);
                    while (!this.channel.finishConnect()) {
                        long remMs = remainingMillis(deadline);
                        if (remMs <= 0) {
                            throw new IOException("Unix socket connect timed out after " + this.timeoutMs + "ms");
                        }
                        int ready = this.selector.select(remMs);
                        if (ready == 0) {
                            throw new IOException("Unix socket connect timed out after " + this.timeoutMs + "ms");
                        }
                        this.selector.selectedKeys().clear();
                    }
                    key.interestOps(0);
                }
            } catch (IOException e) {
                close();
                throw e;
            }
        }

        private static long remainingMillis(long deadlineNanos) {
            long rem = deadlineNanos - System.nanoTime();
            if (rem <= 0) {
                return 0;
            }
            return Math.max(1L, TimeUnit.NANOSECONDS.toMillis(rem));
        }

        @Override
        public void writeAll(byte[] data) throws IOException {
            ByteBuffer buf = ByteBuffer.wrap(data);
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
            SelectionKey key = channel.register(selector, SelectionKey.OP_WRITE);
            try {
                while (buf.hasRemaining()) {
                    int n = channel.write(buf);
                    if (n > 0) {
                        continue;
                    }
                    long remMs = remainingMillis(deadline);
                    if (remMs <= 0 || selector.select(remMs) == 0) {
                        throw new IOException("Unix socket write timed out after " + timeoutMs + "ms");
                    }
                    selector.selectedKeys().clear();
                }
            } finally {
                if (key.isValid()) {
                    key.interestOps(0);
                }
            }
        }

        @Override
        public int readSome(byte[] buf) throws IOException {
            ByteBuffer bb = ByteBuffer.wrap(buf);
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
            SelectionKey key = channel.register(selector, SelectionKey.OP_READ);
            try {
                while (true) {
                    int n = channel.read(bb);
                    if (n != 0) {
                        return n;
                    }
                    long remMs = remainingMillis(deadline);
                    if (remMs <= 0 || selector.select(remMs) == 0) {
                        throw new IOException("Unix socket read timed out after " + timeoutMs + "ms");
                    }
                    selector.selectedKeys().clear();
                }
            } finally {
                if (key.isValid()) {
                    key.interestOps(0);
                }
            }
        }

        @Override
        public void close() {
            try {
                selector.close();
            } catch (IOException ignored) {
            }
            try {
                channel.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static final class RespReader {
        private final RespTransport transport;
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        private final byte[] scratch = new byte[4096];
        private byte[] cache = new byte[0];
        private int pos = 0;

        RespReader(RespTransport transport) {
            this.transport = transport;
        }

        private void fill() throws IOException {
            int n = transport.readSome(scratch);
            if (n < 0) {
                throw new EOFException("Unexpected EOF from Redis/Valkey server");
            }
            if (pos > 0 && pos < cache.length) {
                buf.reset();
                buf.write(cache, pos, cache.length - pos);
                buf.write(scratch, 0, n);
                cache = buf.toByteArray();
                pos = 0;
            } else {
                cache = new byte[n];
                System.arraycopy(scratch, 0, cache, 0, n);
                pos = 0;
            }
        }

        private byte readByte() throws IOException {
            while (pos >= cache.length) {
                fill();
            }
            return cache[pos++];
        }

        private byte[] readExact(int len) throws IOException {
            byte[] out = new byte[len];
            int copied = 0;
            while (copied < len) {
                if (pos >= cache.length) {
                    fill();
                }
                int avail = Math.min(len - copied, cache.length - pos);
                System.arraycopy(cache, pos, out, copied, avail);
                pos += avail;
                copied += avail;
            }
            return out;
        }

        private String readLine() throws IOException {
            ByteArrayOutputStream line = new ByteArrayOutputStream();
            while (true) {
                byte b = readByte();
                if (b == '\r') {
                    byte next = readByte();
                    if (next == '\n') {
                        return line.toString(StandardCharsets.UTF_8);
                    }
                    line.write(b);
                    line.write(next);
                } else {
                    line.write(b);
                }
            }
        }

        RespReply readValue() throws IOException {
            String line = readLine();
            if (line.isEmpty()) {
                throw new IOException("Empty RESP reply line");
            }
            char prefix = line.charAt(0);
            String payload = line.substring(1);
            return switch (prefix) {
                case '+', '-', ':' -> new RespReply(prefix, payload);
                case '$' -> {
                    int length = Integer.parseInt(payload);
                    if (length < 0) {
                        yield new RespReply('$', null);
                    }
                    byte[] data = readExact(length);
                    byte[] crlf = readExact(2);
                    if (crlf[0] != '\r' || crlf[1] != '\n') {
                        throw new IOException("Malformed RESP bulk string terminator");
                    }
                    yield new RespReply('$', new String(data, StandardCharsets.UTF_8));
                }
                case '*' -> {
                    int count = Integer.parseInt(payload);
                    if (count < 0) {
                        yield new RespReply('*', null);
                    }
                    for (int i = 0; i < count; i++) {
                        readValue();
                    }
                    yield new RespReply('*', "array(" + count + ")");
                }
                default -> throw new IOException("Unsupported RESP prefix: " + prefix);
            };
        }
    }

    private static SSLContext buildClientSslContext(
            DatabaseConfig config,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath) throws Exception {
        boolean hasCustomTls = (config.getSslCa() != null && !config.getSslCa().isBlank())
                || (config.getSslCert() != null && !config.getSslCert().isBlank())
                || (config.getSslKey() != null && !config.getSslKey().isBlank());
        Path caPath = overrideCaPath;
        if (caPath == null && tlsBundle != null) {
            caPath = tlsBundle.caPath();
        }
        if (caPath == null && !config.getSslCa().isBlank()) {
            caPath = Path.of(config.getSslCa()).toAbsolutePath().normalize();
        }
        if (caPath == null && tlsBundle == null && !hasCustomTls) {
            Path managedCa = Path.of("certs", "ca.pem");
            if (Files.isRegularFile(managedCa) && !Files.isSymbolicLink(managedCa)) {
                caPath = managedCa.toAbsolutePath().normalize();
            }
        }

        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        if (caPath != null && Files.isRegularFile(caPath)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);
            int idx = 0;
            try (InputStream is = Files.newInputStream(caPath)) {
                for (Certificate cert : cf.generateCertificates(is)) {
                    trustStore.setCertificateEntry("ca-" + (idx++), cert);
                }
            }
            tmf.init(trustStore);
        } else {
            tmf.init((KeyStore) null);
        }

        KeyManager[] keyManagers = null;
        Path clientCert = null;
        Path clientKey = null;
        if (tlsBundle != null && tlsBundle.clientCertPath() != null && tlsBundle.clientKeyPath() != null) {
            clientCert = tlsBundle.clientCertPath();
            clientKey = tlsBundle.clientKeyPath();
        } else if (config.isRequireX509() && tlsBundle != null && tlsBundle.customCerts()
                && tlsBundle.serverCertPath() != null && tlsBundle.serverKeyPath() != null
                && Files.isRegularFile(tlsBundle.serverCertPath())
                && Files.isRegularFile(tlsBundle.serverKeyPath())) {
            clientCert = tlsBundle.serverCertPath();
            clientKey = tlsBundle.serverKeyPath();
        } else if (config.isRequireX509() && tlsBundle == null && !hasCustomTls) {
            Path sc = Path.of("certs", "client", "client-cert.pem");
            Path sk = Path.of("certs", "client", "client-key.pem");
            if (Files.isRegularFile(sc) && Files.isRegularFile(sk)
                    && !Files.isSymbolicLink(sc) && !Files.isSymbolicLink(sk)) {
                clientCert = sc.toAbsolutePath().normalize();
                clientKey = sk.toAbsolutePath().normalize();
            }
        }
        if (clientCert != null && clientKey != null
                && Files.isRegularFile(clientCert) && Files.isRegularFile(clientKey)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            List<Certificate> certs = new ArrayList<>();
            try (InputStream is = Files.newInputStream(clientCert)) {
                for (Certificate cert : cf.generateCertificates(is)) {
                    certs.add(cert);
                }
            }
            PrivateKey privateKey = loadPkcs8PrivateKey(clientKey);
            if (privateKey != null && !certs.isEmpty()) {
                KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
                keyStore.load(null, null);
                keyStore.setKeyEntry("client", privateKey, new char[0], certs.toArray(new Certificate[0]));
                KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(keyStore, new char[0]);
                keyManagers = kmf.getKeyManagers();
            }
        }

        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(keyManagers, tmf.getTrustManagers(), null);
        return ctx;
    }

    private static PrivateKey loadPkcs8PrivateKey(Path keyPath) {
        try {
            String pem = Files.readString(keyPath, StandardCharsets.UTF_8);
            byte[] der;
            if (pem.contains("BEGIN PRIVATE KEY")) {
                String base64 = pem
                        .replace("-----BEGIN PRIVATE KEY-----", "")
                        .replace("-----END PRIVATE KEY-----", "")
                        .replaceAll("\\s+", "");
                der = Base64.getDecoder().decode(base64);
            } else {
                der = convertPemKeyToPkcs8Der(pem);
                if (der == null || der.length == 0) {
                    return null;
                }
            }
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
            for (String alg : new String[] { "EC", "RSA", "Ed25519" }) {
                try {
                    return KeyFactory.getInstance(alg).generatePrivate(spec);
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static byte[] convertPemKeyToPkcs8Der(String pem) {
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    "openssl", "pkcs8", "-topk8", "-nocrypt", "-inform", "PEM", "-outform", "DER");
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            Process p = pb.start();
            try (OutputStream os = p.getOutputStream()) {
                os.write(pem.getBytes(StandardCharsets.UTF_8));
            } catch (IOException ignored) {
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            try (InputStream is = p.getInputStream()) {
                int r;
                while ((r = is.read(buf)) != -1) {
                    if (out.size() < 65536) {
                        out.write(buf, 0, Math.min(r, 65536 - out.size()));
                    }
                }
            }
            if (!p.waitFor(5, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return null;
            }
            return p.exitValue() == 0 ? out.toByteArray() : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static RespTransport openConnection(
            String dbName,
            DatabaseConfig config,
            int timeoutMs,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath) throws Exception {
        if (!BinaryManager.isWindows() && dbName != null && !dbName.isBlank()) {
            try {
                Path sockPath = SecurityUtils.resolveUnixSocketPath(config.getPort(), dbName);
                if (Files.exists(sockPath)) {
                    return new UnixChannelRespTransport(sockPath, timeoutMs);
                }
            } catch (Exception ignored) {
            }
        }

        String host = DatabaseManager.resolveConnectHost(config.getIp());
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(host, config.getPort()), timeoutMs);
        raw.setSoTimeout(timeoutMs);
        if (!config.isSsl()) {
            return new StreamRespTransport(raw);
        }

        try {
            SSLContext ctx = buildClientSslContext(config, tlsBundle, overrideCaPath);
            SSLSocket sslSocket = (SSLSocket) ctx.getSocketFactory()
                    .createSocket(raw, host, config.getPort(), true);
            boolean allowTls12 = config.getTlsVersion() != null
                    && config.getTlsVersion().toLowerCase(Locale.ROOT).contains("tlsv1.2");
            sslSocket.setEnabledProtocols(
                    allowTls12 ? new String[] { "TLSv1.3", "TLSv1.2" } : new String[] { "TLSv1.3" });
            SSLParameters params = sslSocket.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("");
            sslSocket.setSSLParameters(params);
            sslSocket.setSoTimeout(timeoutMs);
            sslSocket.startHandshake();
            return new StreamRespTransport(sslSocket);
        } catch (Exception e) {
            try {
                raw.close();
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    private static void authenticate(RespTransport transport, RespReader reader, DatabaseConfig config)
            throws IOException {
        String username = config.getUsername() != null ? config.getUsername().trim() : "default";
        if (username.isEmpty()) {
            username = "default";
        }
        String password = config.getPassword() != null ? new String(config.getPassword()) : "";
        boolean isDefault = "default".equalsIgnoreCase(username);

        if (!isDefault) {
            transport.writeAll(encodeRespCommand("AUTH", username, password));
            RespReply reply = reader.readValue();
            if (reply.type() == '-'
                    && reply.value() != null
                    && reply.value().toLowerCase(Locale.ROOT).contains("wrong number of arguments")
                    && !password.isEmpty()) {
                transport.writeAll(encodeRespCommand("AUTH", password));
                reply = reader.readValue();
            }
            if (reply.type() == '-') {
                throw new IOException("Redis/Valkey AUTH failed: " + reply.value());
            }
        } else if (!password.isEmpty()) {
            transport.writeAll(encodeRespCommand("AUTH", password));
            RespReply reply = reader.readValue();
            if (reply.type() == '-') {
                throw new IOException("Redis/Valkey AUTH failed: " + reply.value());
            }
        }
    }

    public static void applyRuntimeAuth(
            String dbName,
            DatabaseConfig config,
            int majorVersion,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath) throws Exception {
        String username = config.getUsername() != null ? config.getUsername().trim() : "default";
        if (username.isEmpty()) {
            username = "default";
        }
        String password = config.getPassword() != null ? new String(config.getPassword()) : "";
        boolean isDefaultUser = "default".equalsIgnoreCase(username);
        String rawIp = DatabaseManager.normalizeBindAddress(config.getIp());
        boolean isLoopback = DatabaseManager.isLoopbackBindAddress(rawIp);

        validateAclUsername(config, majorVersion);

        try (RespTransport transport = openConnection(dbName, config, 5000, tlsBundle, overrideCaPath)) {
            RespReader reader = new RespReader(transport);
            if (majorVersion >= 6) {
                String authToken = password.isEmpty() ? "nopass" : (">" + password);
                if (isDefaultUser) {
                    runRuntimeAuthCmd(transport, reader, "ACL", "SETUSER", "default", "on", "resetpass",
                            authToken, "~*", "+@all");
                } else {
                    runRuntimeAuthCmd(transport, reader, "ACL", "SETUSER", username, "on", "resetpass",
                            authToken, "~*", "+@all");
                    runRuntimeAuthCmd(transport, reader, "ACL", "SETUSER", "default", "off", "resetpass");
                }
            } else {
                if (!isDefaultUser) {
                    System.err.println("[RedisEngine] WARNING: Redis " + majorVersion
                            + ".x does not support ACL users; falling back to single 'requirepass' password (username '"
                            + username + "' ignored).");
                }
                if (!password.isEmpty()) {
                    runRuntimeAuthCmd(transport, reader, "CONFIG", "SET", "requirepass", password);
                }
            }
            if (password.isEmpty() && !isLoopback) {
                runRuntimeAuthCmd(transport, reader, "CONFIG", "SET", "protected-mode", "no");
            }
        }
    }

    private static void runRuntimeAuthCmd(RespTransport transport, RespReader reader, String... parts)
            throws IOException {
        transport.writeAll(encodeRespCommand(parts));
        RespReply reply = reader.readValue();
        if (reply.type() == '-') {
            throw new IOException("Redis runtime auth command " + parts[0] + " failed: " + reply.value());
        }
    }

    public static RespReply sendCommand(
            String dbName,
            DatabaseConfig config,
            int timeoutMs,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath,
            boolean authenticate,
            String... command) throws Exception {
        try (RespTransport transport = openConnection(dbName, config, timeoutMs, tlsBundle, overrideCaPath)) {
            RespReader reader = new RespReader(transport);
            if (authenticate) {
                authenticate(transport, reader, config);
            }
            transport.writeAll(encodeRespCommand(command));
            return reader.readValue();
        }
    }

    public static boolean ping(
            String dbName,
            DatabaseConfig config,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath) {
        try {
            RespReply reply = sendCommand(dbName, config, 3000, tlsBundle, overrideCaPath, true, "PING");
            return reply.type() == '+' && "PONG".equalsIgnoreCase(reply.value());
        } catch (Exception e) {
            LogManager.debug("Redis/Valkey ping failed for '" + dbName + "': " + e.getMessage());
            return false;
        }
    }

    public static boolean shutdown(
            String dbName,
            DatabaseConfig config,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath) {
        try (RespTransport transport = openConnection(dbName, config, 5000, tlsBundle, overrideCaPath)) {
            RespReader reader = new RespReader(transport);
            authenticate(transport, reader, config);
            transport.writeAll(encodeRespCommand("SHUTDOWN", "SAVE"));
            try {
                RespReply reply = reader.readValue();
                if (reply.type() == '-') {
                    LogManager.debug("Redis/Valkey SHUTDOWN SAVE returned error for '" + dbName + "': "
                            + reply.value());
                    return false;
                }
            } catch (IOException ignored) {
            }
            return true;
        } catch (Exception e) {
            LogManager.debug("Redis/Valkey shutdown command failed for '" + dbName + "': " + e.getMessage());
            return false;
        }
    }

    public static void createBackupSnapshot(
            String dbName,
            DatabaseConfig config,
            Path dataDir,
            Path destRdbPath,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath) throws Exception {
        try (RespTransport transport = openConnection(dbName, config, 300_000, tlsBundle, overrideCaPath)) {
            RespReader reader = new RespReader(transport);
            authenticate(transport, reader, config);
            boolean saved = false;
            for (int attempt = 0; attempt < 60; attempt++) {
                transport.writeAll(encodeRespCommand("SAVE"));
                RespReply reply = reader.readValue();
                if (reply.type() == '+' && "OK".equalsIgnoreCase(reply.value())) {
                    saved = true;
                    break;
                }
                if (reply.type() == '-'
                        && reply.value() != null
                        && reply.value().toLowerCase(Locale.ROOT).contains("background save already in progress")
                        && attempt < 59) {
                    Thread.sleep(500L);
                    continue;
                }
                throw new IOException("Redis/Valkey SAVE failed: " + reply.value());
            }
            if (!saved) {
                throw new IOException("Redis/Valkey SAVE timed out waiting for background save");
            }
        }

        Path srcRdb = dataDir.resolve("dump.rdb");
        if (!Files.isRegularFile(srcRdb)) {
            throw new IOException("Expected RDB snapshot not found at " + srcRdb);
        }
        if (destRdbPath.getParent() != null) {
            Files.createDirectories(destRdbPath.getParent());
        }
        IOException lastEx = null;
        for (int attempt = 0; attempt < 5; attempt++) {
            try {
                Files.copy(srcRdb, destRdbPath, StandardCopyOption.REPLACE_EXISTING);
                SecurityUtils.secureFile(destRdbPath);
                return;
            } catch (IOException e) {
                lastEx = e;
                if (attempt < 4) {
                    try {
                        Thread.sleep(100L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw new IOException("Interrupted while copying RDB snapshot", ie);
                    }
                }
            }
        }
        if (lastEx != null) {
            throw lastEx;
        }
    }
}
