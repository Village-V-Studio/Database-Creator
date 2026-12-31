package com.villagev.studio.dbc.core;

import java.io.BufferedInputStream;
import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.RandomAccessFile;
import java.net.InetAddress;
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
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.tukaani.xz.XZInputStream;
import com.villagev.studio.dbc.config.DatabaseConfig;

public class PostgresEngine {
    public static final String EMBEDDED_POSTGRES_VERSION = "17.12.0";
    public static final String EMBEDDED_POSTGRES_GROUP_PATH = "io/zonky/test/postgres";
    public static final String EMBEDDED_POSTGRES_BASE_URL = "https://repo1.maven.org/maven2/"
            + EMBEDDED_POSTGRES_GROUP_PATH;

    private static final Map<String, String> EMBEDDED_POSTGRES_ARTIFACTS;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("embedded-postgres-binaries-linux-amd64",
                "7a8951dc117490f2d4161600836c8b1055306aff86e0a472aad55457651e5cbd");
        m.put("embedded-postgres-binaries-linux-arm64v8",
                "b1b880df7027b711852b6fb64d8ceb4d149e1d02bc5fc7665b6af881c64d0fdc");
        m.put("embedded-postgres-binaries-linux-amd64-alpine",
                "294cbf546acdf860005c1cd12e651a683e4364e30b354e19a59a3df52b3255e5");
        m.put("embedded-postgres-binaries-linux-arm64v8-alpine",
                "2c74a017bdbc04a120d90b194f0dc5d3d74d0270f5eeae9aa7a893c160b2224f");
        m.put("embedded-postgres-binaries-darwin-amd64",
                "aa639f96ffc1358a6191364835d93a8739289cee01d95ff1eab54ffe365625a8");
        m.put("embedded-postgres-binaries-darwin-arm64v8",
                "31fcf0b329fa909e050c1bc615bdb0fd6180add1043c2612f5acd5a086449c0b");
        m.put("embedded-postgres-binaries-windows-amd64",
                "bebadbe868ed53adb1c12033a381e41005915205ea9fedaa2349f5467fa7016b");
        EMBEDDED_POSTGRES_ARTIFACTS = Map.copyOf(m);
    }

    private static final Pattern VERSION_PATTERN = Pattern.compile("\\b(\\d+)\\.");
    private static final Pattern SAFE_IDENT_PATTERN = Pattern.compile("^[a-zA-Z0-9_]{1,63}$");
    private static final Pattern SAFE_HOST_PATTERN = Pattern.compile("^[a-zA-Z0-9.:_-]+$");
    private static final int PG_SSL_REQUEST_CODE = 80877103;
    private static final int PG_PROTOCOL_V3 = 196608;
    private static final String INIT_MARKER_PREFIX = ".dbc_pg_initializing_";
    private static final String MANAGED_USER_MARKER_NAME = ".dbc_managed_user";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public record PgCapabilities(boolean ok, int majorVersion, boolean hasPgDump) {
    }

    private record PgMessage(byte type, byte[] payload) {
    }

    public static String escapePgConfString(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("\\", "\\\\")
                .replace("'", "''")
                .replace("\n", "\\n")
                .replace("\r", "\\r");
    }

    private static void appendEscapedPgSqlEstring(Appendable out, char[] chars) throws IOException {
        if (chars == null) {
            return;
        }
        for (char c : chars) {
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '\'' -> out.append("''");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> out.append(c);
            }
        }
    }

    private static String escapePgSqlEstring(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length());
        try {
            appendEscapedPgSqlEstring(sb, value.toCharArray());
        } catch (IOException ignored) {
        }
        return sb.toString();
    }

    private static String quoteIdent(String ident) {
        if (ident == null || !SAFE_IDENT_PATTERN.matcher(ident).matches()) {
            throw new IllegalArgumentException("Invalid PostgreSQL identifier: '" + ident + "'");
        }
        return "\"" + ident + "\"";
    }

    public static File resolveBinariesDir(File preferredDir) {
        if (preferredDir == null) {
            preferredDir = new File("postgres_binaries");
        }
        if (BinaryManager.canExecuteInDirectory(preferredDir)) {
            return preferredDir;
        }
        File fallbackDir = new File(System.getProperty("user.home", "."), ".dbc/postgres_binaries");
        System.out.println("\n[PostgresEngine] NOTICE: Directory '" + preferredDir.getAbsolutePath()
                + "' does not permit binary execution (mounted with noexec or NTFS permissions).");
        System.out.println("[PostgresEngine] Relocating PostgreSQL binaries to: " + fallbackDir.getAbsolutePath());
        fallbackDir.mkdirs();
        SecurityUtils.secureDirectory(fallbackDir.toPath());
        return fallbackDir;
    }

    public static Path resolveSocketDir() throws IOException {
        Path runDir = Path.of(System.getProperty("user.home", "."), ".dbc", "run");
        if (Files.isSymbolicLink(runDir)) {
            throw new SecurityException("Refusing symlinked socket directory: " + runDir);
        }
        Files.createDirectories(runDir);
        SecurityUtils.secureDirectory(runDir);
        Path resolved = runDir.toAbsolutePath().normalize();
        if (resolved.toString().length() <= 76) {
            return resolved;
        }

        String uid = resolvePosixUid();
        Path baseTmp = Path.of(System.getProperty("java.io.tmpdir", "/tmp"));
        if (!BinaryManager.isWindows()) {
            Path posixTmp = Path.of("/tmp");
            if (Files.isDirectory(posixTmp) && !Files.isSymbolicLink(posixTmp)
                    && posixTmp.toString().length() < baseTmp.toString().length()) {
                baseTmp = posixTmp;
            }
        }
        Path tmpRunDir = baseTmp.resolve("dbc_" + uid);
        if (Files.isSymbolicLink(tmpRunDir)) {
            throw new SecurityException("Refusing symlinked temp socket directory: " + tmpRunDir);
        }
        Files.createDirectories(tmpRunDir);
        SecurityUtils.secureDirectory(tmpRunDir);
        return tmpRunDir.toAbsolutePath().normalize();
    }

    public static Path resolveSocketFile(int port) throws IOException {
        return resolveSocketDir().resolve(".s.PGSQL." + port);
    }

    private static String resolvePosixUid() {
        if (BinaryManager.isWindows()) {
            return "0";
        }
        try {
            Process p = new ProcessBuilder("id", "-u").start();
            String out = new String(readOutputCapped(p.getInputStream(), 64), StandardCharsets.UTF_8).trim();
            if (p.waitFor(3, TimeUnit.SECONDS) && !out.isEmpty() && out.chars().allMatch(Character::isDigit)) {
                return out;
            }
        } catch (Exception ignored) {
        }
        return String.valueOf(Math.abs(System.getProperty("user.name", "user").hashCode()));
    }

    private static boolean isMuslLinux() {
        if (!BinaryManager.isLinux()) {
            return false;
        }
        if (Files.exists(Path.of("/etc/alpine-release"))) {
            return true;
        }
        for (String dir : new String[] { "/lib", "/usr/lib" }) {
            File d = new File(dir);
            if (!d.isDirectory()) {
                continue;
            }
            String[] names = d.list();
            if (names != null) {
                for (String n : names) {
                    if (n.startsWith("ld-musl-")) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static List<String> platformArtifactCandidates() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        boolean isArm = arch.contains("aarch64") || arch.contains("arm64") || arch.contains("armv8");
        boolean isX64 = arch.contains("amd64") || arch.contains("x86_64") || arch.equals("x64");

        if (BinaryManager.isWindows()) {
            String wow64 = String.valueOf(System.getenv("PROCESSOR_ARCHITEW6432")).toLowerCase(Locale.ROOT);
            String procArch = String.valueOf(System.getenv("PROCESSOR_ARCHITECTURE")).toLowerCase(Locale.ROOT);
            if (isX64 || isArm || wow64.contains("amd64") || procArch.contains("amd64")
                    || wow64.contains("arm64") || procArch.contains("arm64")) {
                return List.of("embedded-postgres-binaries-windows-amd64");
            }
            return List.of();
        }
        if (BinaryManager.isMac()) {
            if (isArm) {
                return List.of(
                        "embedded-postgres-binaries-darwin-arm64v8",
                        "embedded-postgres-binaries-darwin-amd64");
            }
            if (isX64) {
                return List.of("embedded-postgres-binaries-darwin-amd64");
            }
            return List.of();
        }
        if (BinaryManager.isLinux()) {
            boolean musl = isMuslLinux();
            if (isArm) {
                return musl
                        ? List.of("embedded-postgres-binaries-linux-arm64v8-alpine",
                                "embedded-postgres-binaries-linux-arm64v8")
                        : List.of("embedded-postgres-binaries-linux-arm64v8",
                                "embedded-postgres-binaries-linux-arm64v8-alpine");
            }
            if (isX64) {
                return musl
                        ? List.of("embedded-postgres-binaries-linux-amd64-alpine",
                                "embedded-postgres-binaries-linux-amd64")
                        : List.of("embedded-postgres-binaries-linux-amd64",
                                "embedded-postgres-binaries-linux-amd64-alpine");
            }
        }
        return List.of();
    }

    public static void configureLibraryEnvironment(Map<String, String> env, File binariesDir) {
        if (env == null || binariesDir == null) {
            return;
        }
        List<String> libPaths = new ArrayList<>();
        for (String sub : new String[] { "lib", "libs" }) {
            File d = new File(binariesDir, sub);
            if (d.isDirectory()) {
                libPaths.add(d.getAbsolutePath());
            }
        }
        if (libPaths.isEmpty()) {
            return;
        }
        if (BinaryManager.isWindows()) {
            String binDir = new File(binariesDir, "bin").getAbsolutePath();
            String joined = binDir + File.pathSeparator + String.join(File.pathSeparator, libPaths);
            String existing = env.get("PATH");
            env.put("PATH", (existing != null && !existing.isBlank()) ? (joined + File.pathSeparator + existing) : joined);
        } else if (BinaryManager.isMac()) {
            String joined = String.join(File.pathSeparator, libPaths);
            String existing = env.get("DYLD_FALLBACK_LIBRARY_PATH");
            env.put("DYLD_FALLBACK_LIBRARY_PATH",
                    (existing != null && !existing.isBlank()) ? (joined + File.pathSeparator + existing) : joined);
        } else {
            String joined = String.join(File.pathSeparator, libPaths);
            String existing = env.get("LD_LIBRARY_PATH");
            env.put("LD_LIBRARY_PATH",
                    (existing != null && !existing.isBlank()) ? (joined + File.pathSeparator + existing) : joined);
        }
    }

    private static File exeInBin(File binariesDir, String name) {
        if (binariesDir == null) {
            return null;
        }
        String ext = BinaryManager.isWindows() ? ".exe" : "";
        File candidate = new File(new File(binariesDir, "bin"), name + ext);
        return candidate.exists() ? candidate : null;
    }

    public static File findPostgresExe(File binariesDir) {
        return exeInBin(binariesDir, "postgres");
    }

    public static File findInitdbExe(File binariesDir) {
        return exeInBin(binariesDir, "initdb");
    }

    public static File findPgCtlExe(File binariesDir) {
        return exeInBin(binariesDir, "pg_ctl");
    }

    public static File findPgDumpExe(File binariesDir) {
        return exeInBin(binariesDir, "pg_dump");
    }

    public static boolean hasPgDump(File binariesDir) {
        return findPgDumpExe(binariesDir) != null;
    }

    public static PgCapabilities detectCapabilities(File binariesDir) {
        File pgExe = findPostgresExe(binariesDir);
        File initdbExe = findInitdbExe(binariesDir);
        File pgCtlExe = findPgCtlExe(binariesDir);
        if (pgExe == null || initdbExe == null || pgCtlExe == null) {
            return new PgCapabilities(false, 0, false);
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(pgExe.getAbsolutePath(), "--version");
            configureLibraryEnvironment(pb.environment(), binariesDir);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            byte[] out = readOutputCapped(p.getInputStream(), 4096);
            boolean finished = p.waitFor(8, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                return new PgCapabilities(false, 0, false);
            }
            if (p.exitValue() != 0) {
                return new PgCapabilities(false, 0, false);
            }
            String text = new String(out, StandardCharsets.UTF_8);
            Matcher m = VERSION_PATTERN.matcher(text);
            int major = m.find() ? Integer.parseInt(m.group(1)) : 17;
            return new PgCapabilities(true, major, hasPgDump(binariesDir));
        } catch (Exception e) {
            return new PgCapabilities(false, 0, false);
        }
    }

    private static boolean validateBinaries(File binariesDir) {
        return detectCapabilities(binariesDir).ok();
    }

    private static List<File> getSearchBinDirs() {
        List<File> dirs = new ArrayList<>();
        if (BinaryManager.isWindows()) {
            for (String envVar : new String[] { "ProgramFiles", "ProgramFiles(x86)" }) {
                String base = System.getenv(envVar);
                if (base == null || base.isBlank()) {
                    continue;
                }
                File pgRoot = new File(base, "PostgreSQL");
                File[] children = pgRoot.isDirectory() ? pgRoot.listFiles() : null;
                if (children != null) {
                    Arrays.sort(children, Comparator.comparing(File::getName).reversed());
                    for (File c : children) {
                        File b = new File(c, "bin");
                        if (b.isDirectory()) {
                            dirs.add(b);
                        }
                    }
                }
            }
            File scoop = new File(System.getProperty("user.home", "."), "scoop/apps/postgresql/current/bin");
            if (scoop.isDirectory()) {
                dirs.add(scoop);
            }
            return dirs;
        }
        if (BinaryManager.isMac()) {
            for (String rootStr : new String[] {
                    "/opt/homebrew/opt", "/usr/local/opt",
                    "/Applications/Postgres.app/Contents/Versions", "/Library/PostgreSQL" }) {
                File root = new File(rootStr);
                File[] children = root.isDirectory() ? root.listFiles() : null;
                if (children != null) {
                    Arrays.sort(children, Comparator.comparing(File::getName).reversed());
                    for (File c : children) {
                        String ln = c.getName().toLowerCase(Locale.ROOT);
                        if (c.isDirectory() && (ln.contains("postgresql") || ln.replace(".", "").chars().allMatch(Character::isDigit))) {
                            File b = new File(c, "bin");
                            if (b.isDirectory()) {
                                dirs.add(b);
                            }
                        }
                    }
                }
            }
            dirs.add(new File("/opt/homebrew/bin"));
            dirs.add(new File("/usr/local/bin"));
            return dirs;
        }
        // Linux
        File usrLibPg = new File("/usr/lib/postgresql");
        File[] pgVers = usrLibPg.isDirectory() ? usrLibPg.listFiles() : null;
        if (pgVers != null) {
            Arrays.sort(pgVers, (a, b) -> {
                int ai = parseLeadingInt(a.getName());
                int bi = parseLeadingInt(b.getName());
                return Integer.compare(bi, ai);
            });
            for (File c : pgVers) {
                File b = new File(c, "bin");
                if (b.isDirectory()) {
                    dirs.add(b);
                }
            }
        }
        File usr = new File("/usr");
        File[] usrChildren = usr.isDirectory() ? usr.listFiles() : null;
        if (usrChildren != null) {
            Arrays.sort(usrChildren, Comparator.comparing(File::getName).reversed());
            for (File c : usrChildren) {
                if (c.isDirectory() && c.getName().startsWith("pgsql-")) {
                    File b = new File(c, "bin");
                    if (b.isDirectory()) {
                        dirs.add(b);
                    }
                }
            }
        }
        dirs.add(new File("/usr/local/bin"));
        dirs.add(new File("/usr/bin"));
        return dirs;
    }

    private static int parseLeadingInt(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static boolean linkSystemPostgres(File binariesDir) {
        String ext = BinaryManager.isWindows() ? ".exe" : "";
        String[] required = { "postgres" + ext, "initdb" + ext, "pg_ctl" + ext };
        String[] optional = { "pg_dump" + ext, "psql" + ext, "pg_isready" + ext };

        for (File searchBin : getSearchBinDirs()) {
            boolean allFound = true;
            for (String exe : required) {
                File f = new File(searchBin, exe);
                if (!f.isFile() || (!BinaryManager.isWindows() && !f.canExecute())) {
                    allFound = false;
                    break;
                }
            }
            if (!allFound) {
                continue;
            }
            File destBin = new File(binariesDir, "bin");
            destBin.mkdirs();
            try {
                List<String> all = new ArrayList<>();
                all.addAll(Arrays.asList(required));
                all.addAll(Arrays.asList(optional));
                for (String exe : all) {
                    File src = new File(searchBin, exe);
                    if (!src.isFile()) {
                        continue;
                    }
                    Path dst = destBin.toPath().resolve(exe);
                    Files.deleteIfExists(dst);
                    if (BinaryManager.isWindows()) {
                        Files.copy(src.toPath(), dst, StandardCopyOption.REPLACE_EXISTING);
                    } else {
                        try {
                            Files.createSymbolicLink(dst, src.toPath());
                        } catch (Exception e) {
                            Files.copy(src.toPath(), dst, StandardCopyOption.REPLACE_EXISTING);
                            chmodModeIfRegular(dst, true);
                        }
                    }
                }
                if (validateBinaries(binariesDir)) {
                    return true;
                }
            } catch (Exception ignored) {
            }
        }
        return false;
    }

    private static boolean tryInstallSystemPostgres(File binariesDir) {
        String envVal = System.getenv("DBC_AUTO_INSTALL_POSTGRES");
        if (envVal == null || envVal.isBlank()) {
            envVal = System.getenv("DBC_AUTO_INSTALL");
        }
        if (envVal == null || (!"1".equals(envVal.trim()) && !"true".equalsIgnoreCase(envVal.trim()))) {
            return false;
        }
        try {
            if (BinaryManager.isMac()) {
                File brew = findFirstExe("brew", List.of("/opt/homebrew/bin", "/usr/local/bin"));
                if (brew != null) {
                    System.out.println("[PostgresEngine] Installing postgresql@17 via Homebrew...");
                    Process p = new ProcessBuilder(brew.getAbsolutePath(), "install", "postgresql@17")
                            .inheritIO().start();
                    p.waitFor(5, TimeUnit.MINUTES);
                    return linkSystemPostgres(binariesDir);
                }
                return false;
            }
            if (!BinaryManager.isLinux()) {
                return false;
            }
            boolean isRoot = "0".equals(resolvePosixUid());
            List<String> prefix = new ArrayList<>();
            if (!isRoot) {
                File sudo = findFirstExe("sudo", List.of("/usr/bin", "/bin"));
                if (sudo != null) {
                    Process st = new ProcessBuilder("sudo", "-n", "true").start();
                    if (st.waitFor(3, TimeUnit.SECONDS) && st.exitValue() == 0) {
                        prefix.add("sudo");
                        prefix.add("-n");
                    }
                }
                if (prefix.isEmpty()) {
                    return false;
                }
            }
            if (findFirstExe("apt-get", List.of("/usr/bin")) != null) {
                runPkg(prefix, "apt-get", "update", "-qq");
                runPkg(prefix, "apt-get", "install", "-y", "-qq", "postgresql");
            } else if (findFirstExe("dnf", List.of("/usr/bin")) != null) {
                runPkg(prefix, "dnf", "install", "-y", "postgresql-server");
            } else if (findFirstExe("apk", List.of("/sbin", "/usr/sbin")) != null) {
                runPkg(prefix, "apk", "add", "--no-cache", "postgresql");
            } else if (findFirstExe("pacman", List.of("/usr/bin")) != null) {
                runPkg(prefix, "pacman", "-S", "--noconfirm", "postgresql");
            }
            return linkSystemPostgres(binariesDir);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static File findFirstExe(String name, List<String> dirs) {
        for (String d : dirs) {
            File f = new File(d, name);
            if (f.isFile() && f.canExecute()) {
                return f;
            }
        }
        return null;
    }

    private static void runPkg(List<String> prefix, String... args) throws Exception {
        List<String> cmd = new ArrayList<>(prefix);
        cmd.addAll(Arrays.asList(args));
        Process p = new ProcessBuilder(cmd).inheritIO().start();
        p.waitFor(5, TimeUnit.MINUTES);
    }

    private static void chmodModeIfRegular(Path p, boolean executable) {
        if (BinaryManager.isWindows() || Files.isSymbolicLink(p) || !Files.isRegularFile(p)) {
            return;
        }
        try {
            if (p.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Set<PosixFilePermission> perms = executable
                        ? EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                                PosixFilePermission.OWNER_EXECUTE)
                        : EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
                Files.setPosixFilePermissions(p, perms);
            } else if (executable) {
                File f = p.toFile();
                f.setReadable(true, true);
                f.setWritable(true, true);
                f.setExecutable(true, true);
            }
        } catch (Exception ignored) {
        }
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

    private static void deleteTree(Path root) {
        if (root == null || !Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try (var stream = Files.walk(root)) {
            stream.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
            });
        } catch (IOException ignored) {
        }
    }

    private static void copyTreePreservingSymlinks(Path srcRoot, Path dstRoot) throws IOException {
        deleteTree(dstRoot);
        try (var stream = Files.walk(srcRoot)) {
            for (Path src : (Iterable<Path>) stream::iterator) {
                Path rel = srcRoot.relativize(src);
                Path dst = dstRoot.resolve(rel);
                if (Files.isSymbolicLink(src)) {
                    if (dst.getParent() != null) {
                        Files.createDirectories(dst.getParent());
                    }
                    Path linkTarget = Files.readSymbolicLink(src);
                    Files.createSymbolicLink(dst, linkTarget);
                } else if (Files.isDirectory(src, LinkOption.NOFOLLOW_LINKS)) {
                    Files.createDirectories(dst);
                } else {
                    if (dst.getParent() != null) {
                        Files.createDirectories(dst.getParent());
                    }
                    Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING);
                    boolean exec = !BinaryManager.isWindows()
                            && (src.toFile().canExecute() || rel.toString().replace("\\", "/").startsWith("bin/"));
                    chmodModeIfRegular(dst, exec);
                }
            }
        }
        SecurityUtils.secureDirectory(dstRoot);
    }

    private static void cachePortableDir(File binariesDir) {
        Path cacheRoot = Path.of(System.getProperty("user.home", "."), ".dbc", "postgres_binaries");
        try {
            Path srcNorm = binariesDir.toPath().toAbsolutePath().normalize();
            if (Files.isSymbolicLink(cacheRoot) || srcNorm.equals(cacheRoot.toAbsolutePath().normalize())) {
                return;
            }
            Path parent = cacheRoot.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
                SecurityUtils.secureDirectory(parent);
            }
            Path tmpCache = parent.resolve(".postgres_cache_tmp_" + ProcessHandle.current().pid());
            copyTreePreservingSymlinks(srcNorm, tmpCache);
            deleteTree(cacheRoot);
            Files.move(tmpCache, cacheRoot, StandardCopyOption.REPLACE_EXISTING);
            SecurityUtils.secureDirectory(cacheRoot);
        } catch (Exception ignored) {
        }
    }

    private static void extractTxzSafely(InputStream txzIn, Path destDir) throws IOException {
        Files.createDirectories(destDir);
        Path destRoot = destDir.toAbsolutePath().normalize();
        try (XZInputStream xz = new XZInputStream(new BufferedInputStream(txzIn))) {
            byte[] header = new byte[512];
            String pendingLongName = null;
            String pendingLongLink = null;
            while (true) {
                int got = readFully(xz, header);
                if (got == 0 || isAllZero(header)) {
                    break;
                }
                if (got < 512) {
                    throw new EOFException("Truncated tar header in PostgreSQL archive");
                }
                byte typeFlag = header[156];
                long size = parseTarOctal(header, 124, 12);
                int mode = (int) parseTarOctal(header, 100, 8);
                String name = pendingLongName != null ? pendingLongName : parseTarEntryName(header);
                String linkName = pendingLongLink != null ? pendingLongLink : parseTarString(header, 157, 100);
                pendingLongName = null;
                pendingLongLink = null;

                if (typeFlag == 'L') {
                    byte[] data = readTarPayload(xz, size);
                    pendingLongName = new String(data, StandardCharsets.UTF_8).replace("\0", "");
                    continue;
                }
                if (typeFlag == 'K') {
                    byte[] data = readTarPayload(xz, size);
                    pendingLongLink = new String(data, StandardCharsets.UTF_8).replace("\0", "");
                    continue;
                }
                if (typeFlag == 'x' || typeFlag == 'g') {
                    byte[] data = readTarPayload(xz, size);
                    Map<String, String> pax = parsePaxHeaders(data);
                    if (pax.containsKey("path")) {
                        pendingLongName = pax.get("path");
                    }
                    if (pax.containsKey("linkpath")) {
                        pendingLongLink = pax.get("linkpath");
                    }
                    continue;
                }

                String norm = name.replace("\\", "/");
                if (norm.startsWith("/")) {
                    throw new SecurityException("Refusing absolute tar entry: " + name);
                }
                List<String> parts = new ArrayList<>();
                for (String p : norm.split("/")) {
                    if (p.isEmpty() || ".".equals(p)) {
                        continue;
                    }
                    if ("..".equals(p)) {
                        throw new SecurityException("Refusing path traversal tar entry: " + name);
                    }
                    parts.add(p);
                }
                if (parts.isEmpty()) {
                    skipTarPayload(xz, size);
                    continue;
                }
                Path target = destRoot.resolve(String.join("/", parts)).normalize();
                if (!target.startsWith(destRoot)) {
                    throw new SecurityException("Tar entry escapes destination directory: " + name);
                }

                if (typeFlag == '5') {
                    skipTarPayload(xz, size);
                    Files.createDirectories(target);
                } else if (typeFlag == '2') {
                    skipTarPayload(xz, size);
                    if (BinaryManager.isWindows()) {
                        continue;
                    }
                    String ln = linkName.replace("\\", "/");
                    if (ln.startsWith("/")) {
                        throw new SecurityException("Refusing absolute symlink in tar: " + name + " -> " + linkName);
                    }
                    Path resolvedLink = target.getParent().resolve(ln).normalize();
                    if (!resolvedLink.startsWith(destRoot)) {
                        throw new SecurityException("Symlink escapes destination: " + name + " -> " + linkName);
                    }
                    if (target.getParent() != null) {
                        Files.createDirectories(target.getParent());
                    }
                    Files.deleteIfExists(target);
                    Files.createSymbolicLink(target, Path.of(ln));
                } else if (typeFlag == '0' || typeFlag == 0) {
                    if (target.getParent() != null) {
                        Files.createDirectories(target.getParent());
                    }
                    copyTarPayloadToFile(xz, size, target);
                    boolean exec = (mode & 0111) != 0 || "bin".equals(parts.get(0));
                    chmodModeIfRegular(target, exec);
                } else {
                    skipTarPayload(xz, size);
                }
            }
        }
    }

    private static int readFully(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int r = in.read(buf, off, buf.length - off);
            if (r < 0) {
                return off;
            }
            off += r;
        }
        return off;
    }

    private static boolean isAllZero(byte[] buf) {
        for (byte b : buf) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static long parseTarOctal(byte[] buf, int off, int len) {
        long val = 0;
        int end = off + len;
        for (int i = off; i < end; i++) {
            byte b = buf[i];
            if (b == 0 || b == ' ') {
                if (val > 0) {
                    break;
                }
                continue;
            }
            if (b >= '0' && b <= '7') {
                val = (val << 3) + (b - '0');
            }
        }
        return val;
    }

    private static String parseTarString(byte[] buf, int off, int len) {
        int end = off;
        int limit = off + len;
        while (end < limit && buf[end] != 0) {
            end++;
        }
        return new String(buf, off, end - off, StandardCharsets.UTF_8);
    }

    private static String parseTarEntryName(byte[] header) {
        String name = parseTarString(header, 0, 100);
        String prefix = parseTarString(header, 345, 155);
        return prefix.isEmpty() ? name : (prefix + "/" + name);
    }

    private static Map<String, String> parsePaxHeaders(byte[] data) {
        Map<String, String> out = new HashMap<>();
        String text = new String(data, StandardCharsets.UTF_8);
        for (String line : text.split("\n")) {
            int sp = line.indexOf(' ');
            if (sp < 0) {
                continue;
            }
            int eq = line.indexOf('=', sp + 1);
            if (eq > sp + 1) {
                out.put(line.substring(sp + 1, eq), line.substring(eq + 1));
            }
        }
        return out;
    }

    private static byte[] readTarPayload(InputStream in, long size) throws IOException {
        byte[] data = new byte[(int) size];
        int got = readFully(in, data);
        if (got < size) {
            throw new EOFException("Truncated tar entry payload");
        }
        long pad = (512 - (size % 512)) % 512;
        if (pad > 0) {
            skipExact(in, pad);
        }
        return data;
    }

    private static void skipTarPayload(InputStream in, long size) throws IOException {
        long pad = (512 - (size % 512)) % 512;
        skipExact(in, size + pad);
    }

    private static void copyTarPayloadToFile(InputStream in, long size, Path dest) throws IOException {
        byte[] buf = new byte[65536];
        long rem = size;
        try (OutputStream out = Files.newOutputStream(dest,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE)) {
            while (rem > 0) {
                int toRead = (int) Math.min(buf.length, rem);
                int r = in.read(buf, 0, toRead);
                if (r < 0) {
                    throw new EOFException("Truncated tar file entry");
                }
                out.write(buf, 0, r);
                rem -= r;
            }
        }
        long pad = (512 - (size % 512)) % 512;
        if (pad > 0) {
            skipExact(in, pad);
        }
    }

    private static void skipExact(InputStream in, long bytes) throws IOException {
        long rem = bytes;
        byte[] scratch = new byte[8192];
        while (rem > 0) {
            long s = in.skip(rem);
            if (s > 0) {
                rem -= s;
            } else {
                int r = in.read(scratch, 0, (int) Math.min(scratch.length, rem));
                if (r < 0) {
                    throw new EOFException("Unexpected EOF skipping tar padding");
                }
                rem -= r;
            }
        }
    }

    private static boolean downloadPortablePostgres(File binariesDir) {
        List<String> candidates = platformArtifactCandidates();
        if (candidates.isEmpty()) {
            return false;
        }
        System.out.println("[PostgresEngine] Preparing portable PostgreSQL " + EMBEDDED_POSTGRES_VERSION + " engine...");
        for (String artifactId : candidates) {
            String expectedSha = EMBEDDED_POSTGRES_ARTIFACTS.get(artifactId);
            if (expectedSha == null) {
                continue;
            }
            String jarName = artifactId + "-" + EMBEDDED_POSTGRES_VERSION + ".jar";
            String jarUrl = EMBEDDED_POSTGRES_BASE_URL + "/" + artifactId + "/" + EMBEDDED_POSTGRES_VERSION + "/" + jarName;
            Path m2Jar = Path.of(System.getProperty("user.home", "."),
                    ".m2", "repository", "io", "zonky", "test", "postgres",
                    artifactId, EMBEDDED_POSTGRES_VERSION, jarName);
            Path tmpJar = null;
            Path tmpExtract = null;
            try {
                Path jarPath;
                if (Files.isRegularFile(m2Jar) && verifySha256(m2Jar, expectedSha)) {
                    jarPath = m2Jar;
                } else {
                    System.out.println("[PostgresEngine] Downloading " + jarName + "...");
                    tmpJar = Files.createTempFile("dbc_pg_", ".jar");
                    HttpClient client = HttpClient.newBuilder()
                            .connectTimeout(Duration.ofSeconds(30))
                            .followRedirects(HttpClient.Redirect.NORMAL)
                            .build();
                    HttpRequest req = HttpRequest.newBuilder()
                            .uri(URI.create(jarUrl))
                            .timeout(Duration.ofMinutes(3))
                            .header("User-Agent", "DBC-PostgresEngine")
                            .GET()
                            .build();
                    HttpResponse<Path> resp = client.send(req, HttpResponse.BodyHandlers.ofFile(tmpJar));
                    if (resp.statusCode() != 200) {
                        throw new IOException("HTTP " + resp.statusCode() + " downloading " + jarName);
                    }
                    if (!verifySha256(tmpJar, expectedSha)) {
                        throw new SecurityException("SHA-256 checksum mismatch for " + jarName);
                    }
                    jarPath = tmpJar;
                }

                Path binPath = binariesDir.toPath().toAbsolutePath().normalize();
                if (binPath.getParent() != null) {
                    Files.createDirectories(binPath.getParent());
                }
                tmpExtract = binPath.getParent().resolve(
                        ".pg_extract_tmp_" + ProcessHandle.current().pid() + "_" + System.nanoTime());
                try (ZipFile zf = new ZipFile(jarPath.toFile())) {
                    ZipEntry txzEntry = null;
                    var entries = zf.entries();
                    while (entries.hasMoreElements()) {
                        ZipEntry e = entries.nextElement();
                        if (e.getName().endsWith(".txz")) {
                            txzEntry = e;
                            break;
                        }
                    }
                    if (txzEntry == null) {
                        throw new IOException("No .txz archive found in " + jarName);
                    }
                    try (InputStream txzIn = zf.getInputStream(txzEntry)) {
                        extractTxzSafely(txzIn, tmpExtract);
                    }
                }
                deleteTree(binPath);
                Files.move(tmpExtract, binPath, StandardCopyOption.REPLACE_EXISTING);
                tmpExtract = null;
                SecurityUtils.secureDirectory(binPath);
                if (validateBinaries(binariesDir)) {
                    cachePortableDir(binariesDir);
                    return true;
                }
                deleteTree(binPath);
            } catch (Exception e) {
                System.err.println("[PostgresEngine] Warning: failed to prepare " + artifactId + ": " + e.getMessage());
            } finally {
                if (tmpJar != null) {
                    try {
                        Files.deleteIfExists(tmpJar);
                    } catch (IOException ignored) {
                    }
                }
                deleteTree(tmpExtract);
            }
        }
        return false;
    }

    public static boolean ensureBinaries(File binariesDir) {
        if (validateBinaries(binariesDir)) {
            return true;
        }
        System.out.println("[PostgresEngine] Checking for system-installed PostgreSQL server...");
        if (linkSystemPostgres(binariesDir)) {
            System.out.println("[PostgresEngine] Successfully linked native PostgreSQL engine from system!");
            return true;
        }
        if (tryInstallSystemPostgres(binariesDir)) {
            System.out.println("[PostgresEngine] Successfully installed and linked PostgreSQL engine!");
            return true;
        }
        File fallbackDir = new File(System.getProperty("user.home", "."), ".dbc/postgres_binaries");
        if (!binariesDir.toPath().toAbsolutePath().normalize()
                .equals(fallbackDir.toPath().toAbsolutePath().normalize())
                && validateBinaries(fallbackDir)) {
            try {
                copyTreePreservingSymlinks(fallbackDir.toPath().toAbsolutePath().normalize(),
                        binariesDir.toPath().toAbsolutePath().normalize());
                if (validateBinaries(binariesDir)) {
                    return true;
                }
            } catch (IOException ignored) {
            }
        }
        if (downloadPortablePostgres(binariesDir)) {
            return validateBinaries(binariesDir);
        }
        System.err.println("[PostgresEngine] PostgreSQL binaries were not found and could not be prepared.");
        return false;
    }

    private static boolean isDataDirInitialized(Path dataDir) {
        return Files.isRegularFile(dataDir.resolve("PG_VERSION"));
    }

    public static void initializeDataDirIfNeeded(File binariesDir, File dataDir) throws Exception {
        Path resolved = dataDir.toPath().toAbsolutePath().normalize();
        Path parent = resolved.getParent() != null ? resolved.getParent() : Path.of(".").toAbsolutePath().normalize();
        Files.createDirectories(parent);
        Path siblingMarker = parent.resolve(INIT_MARKER_PREFIX + dataDir.getName());
        if (Files.exists(siblingMarker)) {
            System.out.println("[PostgresEngine] Detected incomplete initialization for '" + dataDir.getName()
                    + "' from an unexpected interruption. Cleaning up and re-initializing...");
            deleteTree(resolved);
            Files.deleteIfExists(siblingMarker);
        }
        if (isDataDirInitialized(resolved)) {
            SecurityUtils.secureDirectory(resolved);
            return;
        }
        if (!BinaryManager.isWindows() && "0".equals(resolvePosixUid())) {
            throw new IllegalStateException("PostgreSQL refuses to run as root (UID 0). "
                    + "Please run Database Creator as a non-root user for PostgreSQL databases.");
        }
        File initdbExe = findInitdbExe(binariesDir);
        if (initdbExe == null) {
            throw new IllegalStateException("Could not find initdb in " + new File(binariesDir, "bin").getAbsolutePath());
        }
        deleteTree(resolved);
        Files.writeString(siblingMarker, "initializing\n", StandardCharsets.UTF_8);
        SecurityUtils.secureFile(siblingMarker);

        ProcessBuilder pb = new ProcessBuilder(
                initdbExe.getAbsolutePath(),
                "-D", resolved.toString(),
                "-U", "postgres",
                "-A", "trust",
                "--encoding=UTF8",
                "--no-locale");
        pb.directory(binariesDir.getAbsoluteFile());
        configureLibraryEnvironment(pb.environment(), binariesDir);
        pb.environment().put("LC_ALL", "C");
        pb.redirectErrorStream(true);
        Process p = pb.start();
        byte[] out = readOutputCapped(p.getInputStream(), 32768);
        if (!p.waitFor(120, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            deleteTree(resolved);
            throw new RuntimeException("PostgreSQL initdb timed out for '" + dataDir.getName() + "'");
        }
        if (p.exitValue() != 0 || !isDataDirInitialized(resolved)) {
            String details = new String(out, StandardCharsets.UTF_8).trim();
            deleteTree(resolved);
            throw new RuntimeException("PostgreSQL initdb failed for '" + dataDir.getName() + "': "
                    + (details.isEmpty() ? ("exit " + p.exitValue()) : details));
        }
        SecurityUtils.secureDirectory(resolved);
        Files.deleteIfExists(siblingMarker);
    }

    private static record SingleSqlResult(int exitCode, String output) {
    }

    private static SingleSqlResult runSingleSql(File postgresExe, File binariesDir, Path dataDir, String dbName,
            String sql) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(
                postgresExe.getAbsolutePath(),
                "--single", "-j",
                "-D", dataDir.toAbsolutePath().normalize().toString(),
                dbName);
        pb.directory(dataDir.toFile());
        configureLibraryEnvironment(pb.environment(), binariesDir);
        pb.environment().put("LC_ALL", "C");
        pb.redirectErrorStream(true);
        Process p = pb.start();
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        Thread drain = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream is = p.getInputStream()) {
                int r;
                while ((r = is.read(buf)) != -1) {
                    if (captured.size() < 65536) {
                        captured.write(buf, 0, Math.min(r, 65536 - captured.size()));
                    }
                }
            } catch (IOException ignored) {
            }
        }, "dbc-pg-single-drain");
        drain.setDaemon(true);
        drain.start();
        try (BufferedWriter w = new BufferedWriter(
                new OutputStreamWriter(p.getOutputStream(), StandardCharsets.UTF_8))) {
            w.write(sql);
        } catch (IOException ignored) {
        }
        if (!p.waitFor(30, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            drain.join(1000);
            throw new RuntimeException("PostgreSQL single-user bootstrap timed out for '" + dbName + "'");
        }
        drain.join(2000);
        return new SingleSqlResult(p.exitValue(), captured.toString(StandardCharsets.UTF_8));
    }

    private static final Pattern PG_SINGLE_ERROR_PATTERN = Pattern.compile("\\b(?:ERROR|FATAL|PANIC):\\s+");

    private static boolean hasPgSingleError(String output) {
        return output != null && PG_SINGLE_ERROR_PATTERN.matcher(output).find();
    }

    public static void applyBootstrapSql(
            File binariesDir,
            Path dataDir,
            String dbName,
            String safeUser,
            char[] password) throws Exception {
        if (safeUser != null && safeUser.toLowerCase(Locale.ROOT).startsWith("pg_")) {
            throw new IllegalArgumentException(
                    "Invalid PostgreSQL username '" + safeUser + "': role names starting with 'pg_' are reserved.");
        }
        File postgresExe = findPostgresExe(binariesDir);
        if (postgresExe == null) {
            throw new IllegalStateException("Could not find postgres in " + new File(binariesDir, "bin").getAbsolutePath());
        }
        String qDb = quoteIdent(dbName);
        String qUser = quoteIdent(safeUser);
        Path markerPath = dataDir.resolve(MANAGED_USER_MARKER_NAME);
        String prevUser = "";
        if (!Files.isSymbolicLink(markerPath) && Files.isRegularFile(markerPath, LinkOption.NOFOLLOW_LINKS)) {
            try {
                String rawPrev = Files.readString(markerPath, StandardCharsets.UTF_8).trim();
                if (SAFE_IDENT_PATTERN.matcher(rawPrev).matches()) {
                    prevUser = rawPrev;
                }
            } catch (IOException ignored) {
            }
        }

        char[] pwChars = password != null ? password : new char[0];
        StringBuilder pwClause = new StringBuilder();
        if (pwChars.length > 0) {
            pwClause.append("PASSWORD E'");
            appendEscapedPgSqlEstring(pwClause, pwChars);
            pwClause.append('\'');
        } else {
            pwClause.append("PASSWORD NULL");
        }

        StringBuilder roleSql = new StringBuilder();
        roleSql.append("SET password_encryption = 'scram-sha-256';\n\n");
        roleSql.append("ALTER ROLE \"postgres\" WITH LOGIN ").append(pwClause).append(";\n\n");
        if (!"postgres".equalsIgnoreCase(safeUser)) {
            String escUser = escapePgSqlEstring(safeUser);
            roleSql.append("DO $$ BEGIN ")
                    .append("IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '").append(escUser).append("') THEN ")
                    .append("CREATE ROLE ").append(qUser).append(" WITH LOGIN ").append(pwClause).append("; ")
                    .append("ELSE ALTER ROLE ").append(qUser).append(" WITH LOGIN ").append(pwClause).append("; ")
                    .append("END IF; END $$;\n\n");
        }
        if (!prevUser.isEmpty() && !"postgres".equalsIgnoreCase(prevUser) && !prevUser.equalsIgnoreCase(safeUser)) {
            String qPrev = quoteIdent(prevUser);
            String escPrev = escapePgSqlEstring(prevUser);
            roleSql.append("DO $$ BEGIN ")
                    .append("IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '").append(escPrev).append("') THEN ")
                    .append("ALTER ROLE ").append(qPrev).append(" WITH NOLOGIN PASSWORD NULL; ")
                    .append("END IF; END $$;\n\n");
        }

        SingleSqlResult roleRes = runSingleSql(postgresExe, binariesDir, dataDir, "postgres", roleSql.toString());
        if (roleRes.exitCode() != 0 || hasPgSingleError(roleRes.output())) {
            throw new RuntimeException("PostgreSQL role bootstrap failed for '" + dbName + "': "
                    + roleRes.output().trim());
        }

        String escDb = escapePgSqlEstring(dbName);
        SingleSqlResult chkRes = runSingleSql(postgresExe, binariesDir, dataDir, "postgres",
                "SELECT datname FROM pg_database WHERE datname = '" + escDb + "';\n\n");
        if (chkRes.exitCode() != 0 || hasPgSingleError(chkRes.output())) {
            throw new RuntimeException("PostgreSQL database check failed for '" + dbName + "': "
                    + chkRes.output().trim());
        }
        boolean dbExists = chkRes.output().contains("\"" + dbName + "\"")
                || chkRes.output().contains(" " + dbName + "\n");
        String dbSql = dbExists
                ? ("ALTER DATABASE " + qDb + " OWNER TO " + qUser + ";\n\n")
                : ("CREATE DATABASE " + qDb + " OWNER " + qUser + ";\n\n");
        SingleSqlResult dbRes = runSingleSql(postgresExe, binariesDir, dataDir, "postgres", dbSql);
        if (dbRes.exitCode() != 0 || hasPgSingleError(dbRes.output())) {
            throw new RuntimeException("PostgreSQL database bootstrap failed for '" + dbName + "': "
                    + dbRes.output().trim());
        }

        if (!prevUser.isEmpty() && !"postgres".equalsIgnoreCase(prevUser) && !prevUser.equalsIgnoreCase(safeUser)) {
            String qPrev = quoteIdent(prevUser);
            String escPrev = escapePgSqlEstring(prevUser);
            String reassign = "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + escPrev
                    + "') THEN REASSIGN OWNED BY " + qPrev + " TO " + qUser + "; END IF; END $$;\n\n";
            runSingleSql(postgresExe, binariesDir, dataDir, dbName, reassign);
            String drop = "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + escPrev
                    + "') THEN DROP ROLE " + qPrev + "; END IF; END $$;\n\n";
            runSingleSql(postgresExe, binariesDir, dataDir, "postgres", drop);
        }

        if (Files.isSymbolicLink(markerPath)) {
            throw new SecurityException("Refusing to write symlinked managed-user marker: " + markerPath);
        }
        Files.writeString(markerPath, safeUser + "\n", StandardCharsets.UTF_8);
        chmodModeIfRegular(markerPath, false);
        SecurityUtils.secureFile(markerPath);
    }

    public static void writePostgresqlConf(
            Path confPath,
            DatabaseConfig config,
            Path socketDir,
            TlsManager.TlsBundle tlsBundle) throws IOException {
        String rawIp = DatabaseManager.normalizeBindAddress(config.getIp());
        String listenAddr = (rawIp.equals("0.0.0.0") || rawIp.equals("%") || rawIp.equals("::")) ? "*" : rawIp;

        List<String> lines = new ArrayList<>();
        lines.add("# Managed by Database Creator (no credentials stored here)");
        lines.add("listen_addresses = '" + escapePgConfString(listenAddr) + "'");
        lines.add("port = " + config.getPort());
        lines.add("password_encryption = 'scram-sha-256'");
        lines.add("wal_level = replica");
        lines.add("max_wal_senders = 4");
        if (!BinaryManager.isWindows() && socketDir != null) {
            lines.add("unix_socket_directories = '"
                    + escapePgConfString(socketDir.toAbsolutePath().normalize().toString()) + "'");
            lines.add("unix_socket_permissions = 0700");
        } else {
            lines.add("unix_socket_directories = ''");
        }

        if (config.isSsl() && tlsBundle != null) {
            String minProto = tlsBundle.tlsVersion().toLowerCase(Locale.ROOT).contains("tlsv1.2")
                    ? "TLSv1.2"
                    : "TLSv1.3";
            lines.add("ssl = on");
            lines.add("ssl_ca_file = '"
                    + escapePgConfString(tlsBundle.caPath().toAbsolutePath().normalize().toString()) + "'");
            lines.add("ssl_cert_file = '"
                    + escapePgConfString(tlsBundle.serverCertPath().toAbsolutePath().normalize().toString()) + "'");
            lines.add("ssl_key_file = '"
                    + escapePgConfString(tlsBundle.serverKeyPath().toAbsolutePath().normalize().toString()) + "'");
            lines.add("ssl_min_protocol_version = '" + minProto + "'");
        } else {
            lines.add("ssl = off");
        }
        writeSecureTextFile(confPath, String.join("\n", lines) + "\n");
    }

    public static List<String> translatePgHbaHostEntries(String rawHost) {
        List<String> out = new ArrayList<>();
        if (rawHost == null) {
            return out;
        }
        String host = rawHost.trim();
        if (host.isEmpty()) {
            return out;
        }
        if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
            host = host.substring(1, host.length() - 1).trim();
        }
        if ("%".equals(host)) {
            out.add("0.0.0.0/0");
            out.add("::/0");
            return out;
        }
        if (host.contains("%")) {
            String[] parts = host.split("\\.", -1);
            if (parts.length == 4) {
                int firstWild = -1;
                for (int i = 0; i < 4; i++) {
                    if ("%".equals(parts[i])) {
                        firstWild = i;
                        break;
                    }
                }
                if (firstWild >= 0) {
                    boolean valid = true;
                    for (int i = 0; i < firstWild; i++) {
                        try {
                            int octet = Integer.parseInt(parts[i]);
                            if (octet < 0 || octet > 255) {
                                valid = false;
                            }
                        } catch (NumberFormatException e) {
                            valid = false;
                        }
                    }
                    for (int i = firstWild; i < 4; i++) {
                        if (!"%".equals(parts[i])) {
                            valid = false;
                        }
                    }
                    if (valid) {
                        String[] outOctets = new String[4];
                        for (int i = 0; i < 4; i++) {
                            outOctets[i] = i < firstWild ? parts[i] : "0";
                        }
                        out.add(String.join(".", outOctets) + "/" + (firstWild * 8));
                        return out;
                    }
                }
            }
            return out;
        }
        if (host.contains("/")) {
            String[] pair = host.split("/", 2);
            try {
                InetAddress addr = InetAddress.getByName(pair[0]);
                int prefix = Integer.parseInt(pair[1]);
                int maxPrefix = addr.getAddress().length == 16 ? 128 : 32;
                if (prefix >= 0 && prefix <= maxPrefix) {
                    out.add(host);
                    return out;
                }
            } catch (Exception ignored) {
                return out;
            }
        }
        if (host.matches("^[0-9.]+$")) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                if (addr.getAddress().length == 4) {
                    out.add(host + "/32");
                    return out;
                }
            } catch (Exception ignored) {
            }
        }
        if (host.contains(":") && host.matches("^[0-9a-fA-F:.]+$")) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                if (addr.getAddress().length == 16) {
                    out.add(host + "/128");
                    return out;
                }
            } catch (Exception ignored) {
            }
        }
        if (SAFE_HOST_PATTERN.matcher(host).matches()) {
            out.add(host);
        }
        return out;
    }

    public static void writePgHbaConf(Path hbaPath, DatabaseConfig config, boolean hasPassword) throws IOException {
        String authMethod = hasPassword ? "scram-sha-256" : "trust";
        List<String> lines = new ArrayList<>();
        lines.add("# Managed by Database Creator (no credentials stored here)");
        if (!BinaryManager.isWindows()) {
            lines.add("local all postgres trust");
            lines.add("local replication postgres trust");
            lines.add("local all all " + authMethod);
        }
        if (config.isSsl() && config.isRequireSecureTransport()) {
            lines.add("hostnossl all all 0.0.0.0/0 reject");
            lines.add("hostnossl all all ::/0 reject");
            lines.add("hostnossl replication all 0.0.0.0/0 reject");
            lines.add("hostnossl replication all ::/0 reject");
        }
        String connType = config.isSsl() ? "hostssl" : "host";
        String clientCertOpt = (config.isSsl() && config.isRequireX509()) ? " clientcert=verify-ca" : "";

        String allowedRaw = config.getAllowedHosts() != null ? config.getAllowedHosts().trim() : "";
        String rawIp = DatabaseManager.normalizeBindAddress(config.getIp());
        boolean isLoopback = DatabaseManager.isLoopbackBindAddress(rawIp);

        List<String> tcpCidrs = new ArrayList<>();
        if (!allowedRaw.isEmpty()) {
            for (String token : allowedRaw.split(",")) {
                for (String t : translatePgHbaHostEntries(token)) {
                    if (!tcpCidrs.contains(t)) {
                        tcpCidrs.add(t);
                    }
                }
            }
        } else if (!isLoopback) {
            tcpCidrs.add("0.0.0.0/0");
            tcpCidrs.add("::/0");
        }
        for (String fixed : new String[] { "127.0.0.1/32", "::1/128" }) {
            if (!tcpCidrs.contains(fixed)) {
                tcpCidrs.add(fixed);
            }
        }
        if (!rawIp.equals("0.0.0.0") && !rawIp.equals("%") && !rawIp.equals("::")
                && !rawIp.equalsIgnoreCase("localhost") && !rawIp.equals("127.0.0.1") && !rawIp.equals("::1")) {
            for (String t : translatePgHbaHostEntries(rawIp)) {
                if (!tcpCidrs.contains(t)) {
                    tcpCidrs.add(t);
                }
            }
        }
        for (String cidr : tcpCidrs) {
            lines.add(connType + " all all " + cidr + " " + authMethod + clientCertOpt);
        }
        List<String> replCidrs = new ArrayList<>();
        replCidrs.add("127.0.0.1/32");
        replCidrs.add("::1/128");
        if (!rawIp.equals("0.0.0.0") && !rawIp.equals("%") && !rawIp.equals("::")
                && !rawIp.equalsIgnoreCase("localhost") && !rawIp.equals("127.0.0.1") && !rawIp.equals("::1")) {
            for (String t : translatePgHbaHostEntries(rawIp)) {
                if (!replCidrs.contains(t)) {
                    replCidrs.add(t);
                }
            }
        }
        for (String rc : replCidrs) {
            lines.add(connType + " replication postgres " + rc + " " + authMethod + clientCertOpt);
        }
        writeSecureTextFile(hbaPath, String.join("\n", lines) + "\n");
    }

    public static void writeWindowsBootstrapPgHbaConf(Path hbaPath, DatabaseConfig config) throws IOException {
        String connType = config.isSsl() ? "hostssl" : "host";
        String clientCertOpt = (config.isSsl() && config.isRequireX509()) ? " clientcert=verify-ca" : "";
        String rawIp = DatabaseManager.normalizeBindAddress(config.getIp());
        List<String> cidrs = new ArrayList<>();
        cidrs.add("127.0.0.1/32");
        cidrs.add("::1/128");
        if (!rawIp.equals("0.0.0.0") && !rawIp.equals("%") && !rawIp.equals("::")
                && !rawIp.equalsIgnoreCase("localhost") && !rawIp.equals("127.0.0.1") && !rawIp.equals("::1")) {
            for (String t : translatePgHbaHostEntries(rawIp)) {
                if (!cidrs.contains(t)) {
                    cidrs.add(t);
                }
            }
        }
        List<String> lines = new ArrayList<>();
        lines.add("# Temporary bootstrap config managed by Database Creator (no credentials stored here)");
        for (String cidr : cidrs) {
            lines.add(connType + " all postgres " + cidr + " trust" + clientCertOpt);
        }
        lines.add("host all all 0.0.0.0/0 reject");
        lines.add("host all all ::/0 reject");
        writeSecureTextFile(hbaPath, String.join("\n", lines) + "\n");
    }

    public static Long readPostmasterPid(Path dataDir) {
        Path pidFile = dataDir.resolve("postmaster.pid");
        if (Files.isSymbolicLink(pidFile) || !Files.isRegularFile(pidFile, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        try {
            String raw = Files.readString(pidFile, StandardCharsets.UTF_8).trim();
            if (raw.isEmpty()) {
                return null;
            }
            String firstLine = raw.split("\\R", 2)[0].trim();
            if (firstLine.isEmpty() || !firstLine.chars().allMatch(Character::isDigit)) {
                return null;
            }
            long pid = Long.parseLong(firstLine);
            return pid > 1L ? pid : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    public static boolean isPidAlive(Long pid) {
        if (pid == null || pid <= 1L) {
            return false;
        }
        return ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false);
    }

    public static void killPid(Long pid) {
        if (pid == null || pid <= 1L) {
            return;
        }
        ProcessHandle.of(pid).ifPresent(ProcessHandle::destroyForcibly);
    }

    private static List<byte[]> execWireSql(PgTransport tr, String sql) throws IOException {
        byte[] q = (sql + "\0").getBytes(StandardCharsets.UTF_8);
        sendPgPacket(tr, (byte) 'Q', q);
        List<byte[]> rows = new ArrayList<>();
        while (true) {
            PgMessage msg = recvPgMsg(tr);
            if (msg.type() == 'D') {
                rows.add(msg.payload());
            } else if (msg.type() == 'E') {
                throw new IOException("PostgreSQL SQL failed: " + parsePgError(msg.payload()));
            } else if (msg.type() == 'Z') {
                return rows;
            }
        }
    }

    public static long startViaPgCtl(File binariesDir, File dataDir, File logFile) throws Exception {
        File pgCtl = findPgCtlExe(binariesDir);
        if (pgCtl == null) {
            throw new IllegalStateException("Could not find pg_ctl in "
                    + new File(binariesDir, "bin").getAbsolutePath());
        }
        if (logFile.getParentFile() != null) {
            logFile.getParentFile().mkdirs();
        }
        long offset = logFile.exists() ? logFile.length() : 0L;
        ProcessBuilder pb = new ProcessBuilder(
                pgCtl.getAbsolutePath(),
                "-D", dataDir.getAbsolutePath(),
                "-l", logFile.getAbsolutePath(),
                "-w",
                "-t", "30",
                "start");
        pb.directory(binariesDir.getAbsoluteFile());
        configureLibraryEnvironment(pb.environment(), binariesDir);
        pb.environment().put("LC_ALL", "C");
        pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        Process p = pb.start();
        try {
            p.getOutputStream().close();
        } catch (IOException ignored) {
        }
        if (!p.waitFor(40, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new RuntimeException("pg_ctl start timed out for '" + dataDir.getName() + "'");
        }
        if (p.exitValue() != 0) {
            String details = readLogTail(logFile, offset);
            throw new RuntimeException("pg_ctl start failed for '" + dataDir.getName() + "': "
                    + (details.isEmpty() ? ("exit " + p.exitValue()) : details));
        }
        if (logFile.exists()) {
            SecurityUtils.secureFile(logFile.toPath());
        }
        Long pid = readPostmasterPid(dataDir.toPath());
        if (pid == null || !isPidAlive(pid)) {
            shutdown(binariesDir, dataDir);
            throw new RuntimeException("PostgreSQL started via pg_ctl for '" + dataDir.getName()
                    + "', but postmaster PID is missing.");
        }
        return pid;
    }

    private static String readLogTail(File logFile, long offset) {
        if (!logFile.exists()) {
            return "";
        }
        try (RandomAccessFile raf = new RandomAccessFile(logFile, "r")) {
            long len = raf.length();
            if (len <= offset) {
                return "";
            }
            long start = Math.max(offset, len - 4096L);
            raf.seek(start);
            byte[] buf = new byte[(int) (len - start)];
            raf.readFully(buf);
            return new String(buf, StandardCharsets.UTF_8).trim();
        } catch (IOException e) {
            return "";
        }
    }

    public static void applyOnlineBootstrapSql(
            Path dataDir,
            String dbName,
            String safeUser,
            char[] password,
            DatabaseConfig config,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath) throws Exception {
        if (safeUser != null && safeUser.toLowerCase(Locale.ROOT).startsWith("pg_")) {
            throw new IllegalArgumentException(
                    "Invalid PostgreSQL username '" + safeUser + "': role names starting with 'pg_' are reserved.");
        }
        String qDb = quoteIdent(dbName);
        String qUser = quoteIdent(safeUser);
        Path markerPath = dataDir.resolve(MANAGED_USER_MARKER_NAME);
        String prevUser = "";
        if (!Files.isSymbolicLink(markerPath) && Files.isRegularFile(markerPath, LinkOption.NOFOLLOW_LINKS)) {
            try {
                String rawPrev = Files.readString(markerPath, StandardCharsets.UTF_8).trim();
                if (SAFE_IDENT_PATTERN.matcher(rawPrev).matches()) {
                    prevUser = rawPrev;
                }
            } catch (IOException ignored) {
            }
        }

        char[] pwChars = password != null ? password : new char[0];
        StringBuilder pwClause = new StringBuilder();
        if (pwChars.length > 0) {
            pwClause.append("PASSWORD E'");
            appendEscapedPgSqlEstring(pwClause, pwChars);
            pwClause.append('\'');
        } else {
            pwClause.append("PASSWORD NULL");
        }

        StringBuilder roleSql = new StringBuilder();
        roleSql.append("SET password_encryption = 'scram-sha-256';\n");
        roleSql.append("ALTER ROLE \"postgres\" WITH LOGIN ").append(pwClause).append(";\n");
        if (!"postgres".equalsIgnoreCase(safeUser)) {
            String escUser = escapePgSqlEstring(safeUser);
            roleSql.append("DO $$ BEGIN ")
                    .append("IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '").append(escUser).append("') THEN ")
                    .append("CREATE ROLE ").append(qUser).append(" WITH LOGIN ").append(pwClause).append("; ")
                    .append("ELSE ALTER ROLE ").append(qUser).append(" WITH LOGIN ").append(pwClause).append("; ")
                    .append("END IF; END $$;\n");
        }
        if (!prevUser.isEmpty() && !"postgres".equalsIgnoreCase(prevUser) && !prevUser.equalsIgnoreCase(safeUser)) {
            String qPrev = quoteIdent(prevUser);
            String escPrev = escapePgSqlEstring(prevUser);
            roleSql.append("DO $$ BEGIN ")
                    .append("IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '").append(escPrev).append("') THEN ")
                    .append("ALTER ROLE ").append(qPrev).append(" WITH NOLOGIN PASSWORD NULL; ")
                    .append("END IF; END $$;\n");
        }

        try (PgTransport tr = openConnection(
                config, "postgres", "postgres", new char[0], 10_000, tlsBundle, overrideCaPath, false)) {
            try {
                execWireSql(tr, roleSql.toString());
                String escDb = escapePgSqlEstring(dbName);
                List<byte[]> rows = execWireSql(tr, "SELECT 1 FROM pg_database WHERE datname = '" + escDb + "';");
                if (rows.isEmpty()) {
                    execWireSql(tr, "CREATE DATABASE " + qDb + " OWNER " + qUser + ";");
                } else {
                    execWireSql(tr, "ALTER DATABASE " + qDb + " OWNER TO " + qUser + ";");
                }

                if (!prevUser.isEmpty() && !"postgres".equalsIgnoreCase(prevUser)
                        && !prevUser.equalsIgnoreCase(safeUser)) {
                    String qPrev = quoteIdent(prevUser);
                    String escPrev = escapePgSqlEstring(prevUser);
                    try (PgTransport trDb = openConnection(
                            config, "postgres", dbName, new char[0], 10_000, tlsBundle, overrideCaPath, false)) {
                        try {
                            execWireSql(trDb, "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '"
                                    + escPrev + "') THEN REASSIGN OWNED BY " + qPrev + " TO " + qUser
                                    + "; END IF; END $$;");
                        } finally {
                            try {
                                sendPgPacket(trDb, (byte) 'X', new byte[0]);
                            } catch (IOException ignored) {
                            }
                        }
                    }
                    execWireSql(tr, "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '"
                            + escPrev + "') THEN DROP ROLE " + qPrev + "; END IF; END $$;");
                }

                if (Files.isSymbolicLink(markerPath)) {
                    throw new SecurityException("Refusing to write symlinked managed-user marker: " + markerPath);
                }
                Files.writeString(markerPath, safeUser + "\n", StandardCharsets.UTF_8);
                chmodModeIfRegular(markerPath, false);
                SecurityUtils.secureFile(markerPath);

                writePgHbaConf(dataDir.resolve("pg_hba.conf"), config, pwChars.length > 0);
                execWireSql(tr, "SELECT pg_reload_conf();");
            } finally {
                try {
                    sendPgPacket(tr, (byte) 'X', new byte[0]);
                } catch (IOException ignored) {
                }
            }
        }
        if (pwChars.length > 0) {
            // pg_reload_conf() is asynchronous in PostgreSQL; wait until empty trust logins are rejected.
            for (int i = 0; i < 30; i++) {
                try (PgTransport probe = openConnection(
                        config, "postgres", "postgres", new char[0], 2_000, tlsBundle, overrideCaPath, false)) {
                    try {
                        sendPgPacket(probe, (byte) 'X', new byte[0]);
                    } catch (IOException ignored) {
                    }
                } catch (Exception expected) {
                    break;
                }
                Thread.sleep(50);
            }
        }
    }

    private static void writeSecureTextFile(Path path, String content) throws IOException {
        if (path.getParent() != null) {
            Files.createDirectories(path.getParent());
        }
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        if (path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.deleteIfExists(path);
            Set<PosixFilePermission> perms = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE);
            try (OutputStream out = Files.newOutputStream(path,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                out.write(bytes);
            }
            Files.setPosixFilePermissions(path, perms);
        } else {
            Files.write(path, bytes,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
            SecurityUtils.secureFile(path);
        }
    }

    private static byte[] readOutputCapped(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int r;
        while ((r = in.read(buf)) != -1) {
            if (out.size() < maxBytes) {
                out.write(buf, 0, Math.min(r, maxBytes - out.size()));
            }
        }
        return out.toByteArray();
    }

    private interface PgTransport extends AutoCloseable {
        void writeAll(byte[] data) throws IOException;

        int readSome(byte[] buf) throws IOException;

        @Override
        void close();
    }

    private static final class StreamPgTransport implements PgTransport {
        private final Socket socket;
        private final InputStream in;
        private final OutputStream out;

        StreamPgTransport(Socket socket) throws IOException {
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

    private static final class UnixChannelPgTransport implements PgTransport {
        private final SocketChannel channel;
        private final Selector selector;
        private final int timeoutMs;

        UnixChannelPgTransport(Path socketPath, int timeoutMs) throws IOException {
            this.timeoutMs = Math.max(100, timeoutMs);
            this.selector = Selector.open();
            this.channel = SocketChannel.open(StandardProtocolFamily.UNIX);
            try {
                this.channel.configureBlocking(false);
                if (!this.channel.connect(UnixDomainSocketAddress.of(socketPath))) {
                    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(this.timeoutMs);
                    SelectionKey key = this.channel.register(this.selector, SelectionKey.OP_CONNECT);
                    while (!this.channel.finishConnect()) {
                        long remMs = Math.max(1L, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
                        if (deadline - System.nanoTime() <= 0 || this.selector.select(remMs) == 0) {
                            throw new IOException("Unix socket connect timed out");
                        }
                        this.selector.selectedKeys().clear();
                    }
                    if (key.isValid()) {
                        key.interestOps(0);
                    }
                }
            } catch (IOException e) {
                close();
                throw e;
            }
        }

        @Override
        public void writeAll(byte[] data) throws IOException {
            ByteBuffer bb = ByteBuffer.wrap(data);
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
            SelectionKey key = channel.register(selector, SelectionKey.OP_WRITE);
            try {
                while (bb.hasRemaining()) {
                    if (channel.write(bb) > 0) {
                        continue;
                    }
                    long rem = deadline - System.nanoTime();
                    if (rem <= 0 || selector.select(Math.max(1L, TimeUnit.NANOSECONDS.toMillis(rem))) == 0) {
                        throw new IOException("Unix socket write timed out");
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
                    long rem = deadline - System.nanoTime();
                    if (rem <= 0 || selector.select(Math.max(1L, TimeUnit.NANOSECONDS.toMillis(rem))) == 0) {
                        throw new IOException("Unix socket read timed out");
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

    private static byte[] readExact(PgTransport tr, int len) throws IOException {
        byte[] out = new byte[len];
        byte[] scratch = new byte[Math.min(65536, Math.max(256, len))];
        int off = 0;
        while (off < len) {
            int n = Math.min(scratch.length, len - off);
            byte[] tmp = (n == out.length && off == 0) ? out : new byte[n];
            int r = tr.readSome(tmp);
            if (r < 0) {
                throw new EOFException("Unexpected EOF from PostgreSQL server");
            }
            if (tmp != out) {
                System.arraycopy(tmp, 0, out, off, r);
            }
            off += r;
        }
        return out;
    }

    private static PgMessage recvPgMsg(PgTransport tr) throws IOException {
        byte[] hdr = readExact(tr, 5);
        byte type = hdr[0];
        int length = ((hdr[1] & 0xFF) << 24) | ((hdr[2] & 0xFF) << 16) | ((hdr[3] & 0xFF) << 8) | (hdr[4] & 0xFF);
        if (length < 4) {
            throw new IOException("Malformed PostgreSQL message length: " + length);
        }
        byte[] payload = length > 4 ? readExact(tr, length - 4) : new byte[0];
        return new PgMessage(type, payload);
    }

    private static String parsePgError(byte[] payload) {
        List<String> fields = new ArrayList<>();
        int pos = 0;
        while (pos < payload.length) {
            byte ftype = payload[pos];
            if (ftype == 0) {
                break;
            }
            int nul = pos + 1;
            while (nul < payload.length && payload[nul] != 0) {
                nul++;
            }
            String val = new String(payload, pos + 1, nul - (pos + 1), StandardCharsets.UTF_8);
            if (ftype == 'M' || ftype == 'D' || ftype == 'C') {
                fields.add(val);
            }
            pos = nul + 1;
        }
        return fields.isEmpty() ? "PostgreSQL error" : String.join(" | ", fields);
    }

    private static void sendPgStartup(PgTransport tr, Map<String, String> params) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        writeIntBE(body, PG_PROTOCOL_V3);
        for (Map.Entry<String, String> e : params.entrySet()) {
            body.write(e.getKey().getBytes(StandardCharsets.UTF_8));
            body.write(0);
            body.write(e.getValue().getBytes(StandardCharsets.UTF_8));
            body.write(0);
        }
        body.write(0);
        byte[] b = body.toByteArray();
        ByteArrayOutputStream pkt = new ByteArrayOutputStream(b.length + 4);
        writeIntBE(pkt, b.length + 4);
        pkt.write(b);
        tr.writeAll(pkt.toByteArray());
    }

    private static void sendPgPacket(PgTransport tr, byte type, byte[] payload) throws IOException {
        ByteArrayOutputStream pkt = new ByteArrayOutputStream(payload.length + 5);
        pkt.write(type);
        writeIntBE(pkt, payload.length + 4);
        pkt.write(payload);
        tr.writeAll(pkt.toByteArray());
    }

    private static void writeIntBE(ByteArrayOutputStream out, int v) {
        out.write((v >>> 24) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static int readIntBE(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    private static void pgScramSha256Auth(PgTransport tr, char[] password, byte[] mechsRaw) throws Exception {
        String mechs = new String(mechsRaw, StandardCharsets.UTF_8);
        if (!mechs.contains("SCRAM-SHA-256")) {
            throw new IOException("PostgreSQL server did not offer SCRAM-SHA-256 authentication");
        }
        byte[] nonceBytes = new byte[18];
        SECURE_RANDOM.nextBytes(nonceBytes);
        String cNonce = Base64.getEncoder().encodeToString(nonceBytes);
        String cFirstBare = "n=,r=" + cNonce;
        byte[] gs2 = ("n,," + cFirstBare).getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream init = new ByteArrayOutputStream();
        init.write("SCRAM-SHA-256".getBytes(StandardCharsets.US_ASCII));
        init.write(0);
        writeIntBE(init, gs2.length);
        init.write(gs2);
        sendPgPacket(tr, (byte) 'p', init.toByteArray());

        PgMessage m1 = recvPgMsg(tr);
        if (m1.type() == 'E') {
            throw new IOException("PostgreSQL SASL failed: " + parsePgError(m1.payload()));
        }
        if (m1.type() != 'R' || m1.payload().length < 4 || readIntBE(m1.payload(), 0) != 11) {
            throw new IOException("Unexpected PostgreSQL SCRAM-SHA-256 server-first response");
        }
        String sFirst = new String(m1.payload(), 4, m1.payload().length - 4, StandardCharsets.UTF_8);
        Map<String, String> attrs = new HashMap<>();
        for (String item : sFirst.split(",")) {
            int eq = item.indexOf('=');
            if (eq > 0) {
                attrs.put(item.substring(0, eq), item.substring(eq + 1));
            }
        }
        String rNonce = attrs.getOrDefault("r", "");
        if (!rNonce.startsWith(cNonce)) {
            throw new SecurityException("PostgreSQL SCRAM-SHA-256 nonce mismatch");
        }
        byte[] salt = Base64.getDecoder().decode(attrs.get("s"));
        int iters = Integer.parseInt(attrs.get("i"));
        if (iters <= 0 || iters > 1_000_000) {
            throw new SecurityException("Invalid SCRAM-SHA-256 iteration count: " + iters);
        }

        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] saltedPw = skf.generateSecret(new PBEKeySpec(password, salt, iters, 256)).getEncoded();
        byte[] clientKey = hmacSha256(saltedPw, "Client Key".getBytes(StandardCharsets.UTF_8));
        byte[] storedKey = MessageDigest.getInstance("SHA-256").digest(clientKey);
        String cFinalNoProof = "c=biws,r=" + rNonce;
        byte[] authMsg = (cFirstBare + "," + sFirst + "," + cFinalNoProof).getBytes(StandardCharsets.UTF_8);
        byte[] clientSig = hmacSha256(storedKey, authMsg);
        byte[] proof = new byte[clientKey.length];
        for (int i = 0; i < proof.length; i++) {
            proof[i] = (byte) (clientKey[i] ^ clientSig[i]);
        }
        String cFinal = cFinalNoProof + ",p=" + Base64.getEncoder().encodeToString(proof);
        sendPgPacket(tr, (byte) 'p', cFinal.getBytes(StandardCharsets.UTF_8));

        byte[] serverKey = hmacSha256(saltedPw, "Server Key".getBytes(StandardCharsets.UTF_8));
        String expectedServerSig = Base64.getEncoder().encodeToString(hmacSha256(serverKey, authMsg));

        PgMessage m2 = recvPgMsg(tr);
        if (m2.type() == 'E') {
            throw new IOException("PostgreSQL SCRAM-SHA-256 auth rejected: " + parsePgError(m2.payload()));
        }
        if (m2.type() != 'R' || m2.payload().length < 4 || readIntBE(m2.payload(), 0) != 12) {
            throw new IOException("Unexpected PostgreSQL SCRAM-SHA-256 server-final response");
        }
        String sFinal = new String(m2.payload(), 4, m2.payload().length - 4, StandardCharsets.UTF_8);
        String serverSig = "";
        for (String item : sFinal.split(",")) {
            if (item.startsWith("v=")) {
                serverSig = item.substring(2);
            }
        }
        if (!MessageDigest.isEqual(
                serverSig.getBytes(StandardCharsets.UTF_8),
                expectedServerSig.getBytes(StandardCharsets.UTF_8))) {
            throw new SecurityException("PostgreSQL SCRAM-SHA-256 server signature verification failed");
        }
    }

    private static byte[] hmacSha256(byte[] key, byte[] msg) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(msg);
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
        if (caPath == null && config.getSslCa() != null && !config.getSslCa().isBlank()) {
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
            PrivateKey pk = loadPkcs8PrivateKey(clientKey);
            if (pk != null && !certs.isEmpty()) {
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                ks.load(null, null);
                ks.setKeyEntry("client", pk, new char[0], certs.toArray(new Certificate[0]));
                KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(ks, new char[0]);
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
                String b64 = pem.replace("-----BEGIN PRIVATE KEY-----", "")
                        .replace("-----END PRIVATE KEY-----", "")
                        .replaceAll("\\s+", "");
                der = Base64.getDecoder().decode(b64);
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
            byte[] der = readOutputCapped(p.getInputStream(), 65536);
            if (!p.waitFor(5, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return null;
            }
            return p.exitValue() == 0 ? der : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static PgTransport openConnection(
            DatabaseConfig config,
            String user,
            String database,
            char[] password,
            int timeoutMs,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath,
            boolean replication) throws Exception {
        PgTransport tr = null;
        if (!BinaryManager.isWindows()) {
            try {
                Path sockFile = resolveSocketFile(config.getPort());
                if (Files.exists(sockFile)) {
                    tr = new UnixChannelPgTransport(sockFile, timeoutMs);
                }
            } catch (Exception ignored) {
                tr = null;
            }
        }
        if (tr == null) {
            String host = DatabaseManager.resolveConnectHost(config.getIp());
            Socket raw = new Socket();
            raw.connect(new InetSocketAddress(host, config.getPort()), timeoutMs);
            raw.setSoTimeout(timeoutMs);
            if (config.isSsl()) {
                try {
                    DataInputStream dis = new DataInputStream(raw.getInputStream());
                    OutputStream out = raw.getOutputStream();
                    ByteArrayOutputStream req = new ByteArrayOutputStream(8);
                    writeIntBE(req, 8);
                    writeIntBE(req, PG_SSL_REQUEST_CODE);
                    out.write(req.toByteArray());
                    out.flush();
                    int reply = dis.readUnsignedByte();
                    if (reply != 'S') {
                        throw new IOException("PostgreSQL server refused TLS upgrade");
                    }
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
                    tr = new StreamPgTransport(sslSocket);
                } catch (Exception e) {
                    try {
                        raw.close();
                    } catch (IOException ignored) {
                    }
                    throw e;
                }
            } else {
                tr = new StreamPgTransport(raw);
            }
        }

        try {
            Map<String, String> params = new LinkedHashMap<>();
            params.put("user", user);
            if (database != null && !database.isEmpty()) {
                params.put("database", database);
            }
            if (replication) {
                params.put("replication", "true");
            }
            sendPgStartup(tr, params);
            while (true) {
                PgMessage msg = recvPgMsg(tr);
                if (msg.type() == 'R') {
                    int authCode = readIntBE(msg.payload(), 0);
                    if (authCode == 0 || authCode == 12) {
                        continue;
                    } else if (authCode == 10) {
                        byte[] mechs = Arrays.copyOfRange(msg.payload(), 4, msg.payload().length);
                        pgScramSha256Auth(tr, password != null ? password : new char[0], mechs);
                    } else {
                        throw new IOException("Unsupported PostgreSQL auth code: " + authCode);
                    }
                } else if (msg.type() == 'E') {
                    throw new IOException("PostgreSQL startup failed: " + parsePgError(msg.payload()));
                } else if (msg.type() == 'Z') {
                    return tr;
                }
            }
        } catch (Exception e) {
            tr.close();
            throw e;
        }
    }

    public static boolean ping(
            String dbName,
            DatabaseConfig config,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath) {
        try (PgTransport tr = openConnection(
                config, "postgres", "postgres", config.getPassword(), 3000, tlsBundle, overrideCaPath, false)) {
            byte[] q = "SELECT 1;\0".getBytes(StandardCharsets.UTF_8);
            sendPgPacket(tr, (byte) 'Q', q);
            try {
                while (true) {
                    PgMessage m = recvPgMsg(tr);
                    if (m.type() == 'E') {
                        LogManager.debug("PostgreSQL ping error for '" + dbName + "': " + parsePgError(m.payload()));
                        return false;
                    }
                    if (m.type() == 'Z') {
                        return true;
                    }
                }
            } finally {
                try {
                    sendPgPacket(tr, (byte) 'X', new byte[0]);
                } catch (IOException ignored) {
                }
            }
        } catch (Exception e) {
            LogManager.debug("PostgreSQL ping failed for '" + dbName + "': " + e.getMessage());
            return false;
        }
    }

    public static boolean shutdown(File binariesDir, File dataDir) {
        File pgCtl = findPgCtlExe(binariesDir);
        if (pgCtl == null) {
            return false;
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(
                    pgCtl.getAbsolutePath(),
                    "-D", dataDir.getAbsolutePath(),
                    "-m", "fast",
                    "-w",
                    "-t", "15",
                    "stop");
            configureLibraryEnvironment(pb.environment(), binariesDir);
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            Process p = pb.start();
            if (!p.waitFor(20, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                return false;
            }
            return p.exitValue() == 0;
        } catch (Exception e) {
            LogManager.debug("PostgreSQL pg_ctl stop failed for '" + dataDir.getName() + "': " + e.getMessage());
            return false;
        }
    }

    public static String createBackupSnapshot(
            String dbName,
            DatabaseConfig config,
            File binariesDir,
            Path destFile,
            TlsManager.TlsBundle tlsBundle,
            Path overrideCaPath) throws Exception {
        if (destFile.getParent() != null) {
            Files.createDirectories(destFile.getParent());
        }
        File pgDump = findPgDumpExe(binariesDir);
        if (pgDump != null) {
            String hostArg;
            boolean usingSocket = !BinaryManager.isWindows() && Files.exists(resolveSocketFile(config.getPort()));
            hostArg = usingSocket ? resolveSocketDir().toString() : DatabaseManager.resolveConnectHost(config.getIp());
            ProcessBuilder pb = new ProcessBuilder(
                    pgDump.getAbsolutePath(),
                    "-h", hostArg,
                    "-p", String.valueOf(config.getPort()),
                    "-U", "postgres",
                    "--no-password",
                    "-d", dbName);
            Map<String, String> env = pb.environment();
            configureLibraryEnvironment(env, binariesDir);
            if (!usingSocket && config.getPassword() != null && config.getPassword().length > 0) {
                env.put("PGPASSWORD", new String(config.getPassword()));
            }
            if (!usingSocket && config.isSsl()) {
                env.put("PGSSLMODE", "verify-ca");
                Path ca = overrideCaPath != null ? overrideCaPath : (tlsBundle != null ? tlsBundle.caPath() : null);
                if (ca != null) {
                    env.put("PGSSLROOTCERT", ca.toAbsolutePath().normalize().toString());
                }
                if (tlsBundle != null && tlsBundle.clientCertPath() != null && tlsBundle.clientKeyPath() != null
                        && Files.isRegularFile(tlsBundle.clientCertPath())
                        && Files.isRegularFile(tlsBundle.clientKeyPath())) {
                    env.put("PGSSLCERT", tlsBundle.clientCertPath().toAbsolutePath().normalize().toString());
                    env.put("PGSSLKEY", tlsBundle.clientKeyPath().toAbsolutePath().normalize().toString());
                }
            }
            pb.redirectOutput(destFile.toFile());
            Process p = pb.start();
            byte[] err = readOutputCapped(p.getErrorStream(), 16384);
            if (!p.waitFor(5, TimeUnit.MINUTES)) {
                p.destroyForcibly();
                Files.deleteIfExists(destFile);
                throw new RuntimeException("pg_dump timed out after 5 minutes");
            }
            if (p.exitValue() != 0) {
                Files.deleteIfExists(destFile);
                throw new RuntimeException("pg_dump failed (exit " + p.exitValue() + "): "
                        + new String(err, StandardCharsets.UTF_8).trim());
            }
            SecurityUtils.secureFile(destFile);
            return "logical";
        }

        PgCapabilities caps = detectCapabilities(binariesDir);
        String sql = caps.majorVersion() >= 15
                ? "BASE_BACKUP (LABEL 'dbc', CHECKPOINT 'fast', WAL true, MANIFEST 'no')"
                : "BASE_BACKUP LABEL 'dbc' FAST WAL";
        try (PgTransport tr = openConnection(
                config, "postgres", null, config.getPassword(), 300_000, tlsBundle, overrideCaPath, true)) {
            sendPgPacket(tr, (byte) 'Q', (sql + "\0").getBytes(StandardCharsets.UTF_8));
            try (OutputStream tarOut = Files.newOutputStream(destFile,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE)) {
                boolean inLegacyTar = false;
                while (true) {
                    PgMessage msg = recvPgMsg(tr);
                    if (msg.type() == 'd') {
                        byte[] pl = msg.payload();
                        if (caps.majorVersion() >= 15) {
                            if (pl.length > 1 && pl[0] == 'd') {
                                tarOut.write(pl, 1, pl.length - 1);
                            }
                        } else if (inLegacyTar) {
                            tarOut.write(pl);
                        }
                    } else if (msg.type() == 'H') {
                        inLegacyTar = true;
                    } else if (msg.type() == 'c') {
                        inLegacyTar = false;
                    } else if (msg.type() == 'E') {
                        throw new IOException("PostgreSQL BASE_BACKUP failed: " + parsePgError(msg.payload()));
                    } else if (msg.type() == 'Z') {
                        break;
                    }
                }
            } finally {
                try {
                    sendPgPacket(tr, (byte) 'X', new byte[0]);
                } catch (IOException ignored) {
                }
            }
            SecurityUtils.secureFile(destFile);
            return "base";
        } catch (Exception e) {
            Files.deleteIfExists(destFile);
            throw e;
        }
    }
}
