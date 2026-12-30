package com.villagev.studio.dbc.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import com.villagev.studio.dbc.config.DatabaseConfig;

/**
 * Manages shared Root CA, shared/per-DB mTLS client certificates (PKCS#8),
 * and per-database server certificates using the system {@code openssl} CLI.
 */
public class TlsManager {
    private static final int CA_VALIDITY_DAYS = 3650;
    private static final int LEAF_VALIDITY_DAYS = 825;
    private static final Duration RENEW_BEFORE = Duration.ofDays(7);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Pattern DB_NAME_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]+$");
    private static final Pattern DNS_SAN_PATTERN = Pattern.compile(
            "^(\\*\\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$");
    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
    private static final Pattern IPV6_CHARS_PATTERN = Pattern.compile("^[0-9a-fA-F:.]+$");
    private static final DateTimeFormatter UTC_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'")
            .withZone(ZoneOffset.UTC);

    public record TlsBundle(
            Path caPath,
            Path serverCertPath,
            Path serverKeyPath,
            Path clientCertPath,
            Path clientKeyPath,
            String tlsVersion,
            boolean customCerts) {
    }

    public record CertInfo(
            Path path,
            String subject,
            Instant notAfter,
            List<String> sans,
            Set<String> canonicalSans) {
        public String formattedExpiry() {
            return notAfter != null ? UTC_FMT.format(notAfter) : "unknown";
        }
    }

    public record TlsStatus(
            String dbName,
            boolean enabled,
            boolean customCerts,
            String tlsVersion,
            boolean requireSecureTransport,
            boolean requireX509,
            Path caPath,
            Path serverCertPath,
            Path serverKeyPath,
            Path clientCertPath,
            Path clientKeyPath,
            CertInfo caInfo,
            CertInfo serverInfo,
            CertInfo clientInfo,
            List<String> expectedSans,
            String error) {
    }

    private final Path certsDir;
    private final Path databasesDir;

    public TlsManager() {
        this(Path.of("certs"), Path.of("databases"));
    }

    public TlsManager(Path certsDir, Path databasesDir) {
        this.certsDir = certsDir.toAbsolutePath().normalize();
        this.databasesDir = databasesDir.toAbsolutePath().normalize();
    }

    public Path getCertsDir() {
        return certsDir;
    }

    public Path getCaCertPath() {
        return certsDir.resolve("ca.pem");
    }

    public Path getCaKeyPath() {
        return certsDir.resolve("ca-key.pem");
    }

    public Path getSharedClientDir() {
        return certsDir.resolve("client");
    }

    public Path getSharedClientCertPath() {
        return getSharedClientDir().resolve("client-cert.pem");
    }

    public Path getSharedClientKeyPath() {
        return getSharedClientDir().resolve("client-key.pem");
    }

    public Path getDbCertsDir(String dbName) {
        validateDbName(dbName);
        return databasesDir.resolve(dbName).resolve("certs");
    }

    public Path getDbServerCertPath(String dbName) {
        return getDbCertsDir(dbName).resolve("server-cert.pem");
    }

    public Path getDbServerKeyPath(String dbName) {
        return getDbCertsDir(dbName).resolve("server-key.pem");
    }

    public Path getDbClientCertPath(String dbName) {
        return getDbCertsDir(dbName).resolve("client-cert.pem");
    }

    public Path getDbClientKeyPath(String dbName) {
        return getDbCertsDir(dbName).resolve("client-key.pem");
    }

    public static void validateDbName(String dbName) {
        if (dbName == null || dbName.length() > 64 || !DB_NAME_PATTERN.matcher(dbName).matches()) {
            throw new IllegalArgumentException(
                    "Invalid database name for TLS: '" + dbName
                            + "'. Only 1-64 letters, numbers, hyphens, and underscores are allowed.");
        }
    }

    public static String validateTlsVersion(String tlsVersion) {
        if (tlsVersion == null || tlsVersion.isBlank()) {
            return "TLSv1.3";
        }
        Set<String> accepted = new LinkedHashSet<>();
        for (String raw : tlsVersion.split(",")) {
            String token = raw.trim().toLowerCase(Locale.ROOT);
            if (token.isEmpty()) {
                continue;
            }
            switch (token) {
                case "tlsv1.2" -> accepted.add("TLSv1.2");
                case "tlsv1.3" -> accepted.add("TLSv1.3");
                default -> throw new IllegalArgumentException(
                        "Invalid tls-version entry '" + raw.trim()
                                + "'. Only 'TLSv1.2' and 'TLSv1.3' are supported.");
            }
        }
        if (accepted.isEmpty()) {
            throw new IllegalArgumentException("tls-version must specify 'TLSv1.3' or 'TLSv1.2,TLSv1.3'.");
        }
        return String.join(",", accepted);
    }

    public static List<String> buildServerSans(String configuredIp, String extraSslSan) {
        Map<String, String> canonicalToDisplay = new LinkedHashMap<>();
        addSanEntry(canonicalToDisplay, "DNS", "localhost");
        addSanEntry(canonicalToDisplay, "IP", "127.0.0.1");
        addSanEntry(canonicalToDisplay, "IP", "::1");

        String normIp = DatabaseManager.normalizeBindAddress(configuredIp);
        if (!normIp.isEmpty() && !normIp.equals("0.0.0.0") && !normIp.equals("%") && !normIp.equals("::")) {
            addUnprefixedSan(canonicalToDisplay, normIp);
        }

        if (extraSslSan != null && !extraSslSan.isBlank()) {
            for (String raw : extraSslSan.split(",")) {
                String token = raw.trim();
                if (token.isEmpty()) {
                    continue;
                }
                int colonIdx = token.indexOf(':');
                String upper = token.toUpperCase(Locale.ROOT);
                if (upper.startsWith("IP:")) {
                    addSanEntry(canonicalToDisplay, "IP", token.substring(3).trim());
                } else if (upper.startsWith("DNS:")) {
                    addSanEntry(canonicalToDisplay, "DNS", token.substring(4).trim());
                } else if (colonIdx != -1 && !isIpv6Literal(token)) {
                    throw new IllegalArgumentException(
                            "Unsupported SAN entry '" + token + "'. Use 'IP:<addr>' or 'DNS:<host>'.");
                } else {
                    addUnprefixedSan(canonicalToDisplay, token);
                }
            }
        }
        return new ArrayList<>(canonicalToDisplay.values());
    }

    private static void addUnprefixedSan(Map<String, String> map, String value) {
        String clean = value.trim();
        if (clean.startsWith("[") && clean.endsWith("]") && clean.length() > 2) {
            clean = clean.substring(1, clean.length() - 1).trim();
        }
        if (isIpLiteral(clean)) {
            addSanEntry(map, "IP", clean);
        } else {
            addSanEntry(map, "DNS", clean);
        }
    }

    private static void addSanEntry(Map<String, String> map, String type, String rawValue) {
        String value = rawValue.trim();
        if (type.equals("IP")) {
            if (value.startsWith("[") && value.endsWith("]") && value.length() > 2) {
                value = value.substring(1, value.length() - 1).trim();
            }
            if (!isIpLiteral(value)) {
                throw new IllegalArgumentException("Invalid IP SAN value: '" + rawValue + "'.");
            }
            String canonical = canonicalizeSan("IP", value);
            map.putIfAbsent(canonical, "IP:" + value);
        } else {
            if (value.isEmpty() || value.length() > 253 || !DNS_SAN_PATTERN.matcher(value).matches()) {
                throw new IllegalArgumentException("Invalid DNS SAN value: '" + rawValue + "'.");
            }
            String canonical = canonicalizeSan("DNS", value);
            map.putIfAbsent(canonical, "DNS:" + value);
        }
    }

    private static boolean isIpv6Literal(String value) {
        if (value == null || !value.contains(":") || !IPV6_CHARS_PATTERN.matcher(value).matches()) {
            return false;
        }
        try {
            byte[] bytes = InetAddress.getByName(value).getAddress();
            return bytes.length == 16;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isIpLiteral(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        if (IPV4_PATTERN.matcher(value).matches()) {
            return true;
        }
        return isIpv6Literal(value);
    }

    public static String canonicalizeSan(String type, String value) {
        String upperType = type.trim().toUpperCase(Locale.ROOT);
        String cleanVal = value.trim();
        if ("IP".equals(upperType)) {
            if (cleanVal.startsWith("[") && cleanVal.endsWith("]") && cleanVal.length() > 2) {
                cleanVal = cleanVal.substring(1, cleanVal.length() - 1).trim();
            }
            if (!isIpLiteral(cleanVal)) {
                throw new IllegalArgumentException("Invalid IP address for SAN canonicalization: '" + value + "'.");
            }
            try {
                byte[] addr = InetAddress.getByName(cleanVal).getAddress();
                return "IP:" + HexFormat.of().formatHex(addr);
            } catch (Exception e) {
                throw new IllegalArgumentException("Invalid IP address for SAN canonicalization: '" + value + "'.", e);
            }
        }
        return "DNS:" + cleanVal.toLowerCase(Locale.ROOT);
    }

    private static Set<String> canonicalSanSet(List<String> sanEntries) {
        Set<String> out = new LinkedHashSet<>();
        for (String entry : sanEntries) {
            int idx = entry.indexOf(':');
            if (idx > 0) {
                out.add(canonicalizeSan(entry.substring(0, idx), entry.substring(idx + 1)));
            }
        }
        return out;
    }

    public static String findOpenSslExecutable() {
        String envPath = System.getenv("PATH");
        String exeName = BinaryManager.isWindows() ? "openssl.exe" : "openssl";
        if (envPath != null && !envPath.isBlank()) {
            for (String dir : envPath.split(Pattern.quote(File.pathSeparator))) {
                if (dir.isBlank()) {
                    continue;
                }
                Path candidate = Path.of(dir.trim(), exeName);
                if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                    return candidate.toAbsolutePath().toString();
                }
            }
        }
        if (BinaryManager.isWindows()) {
            String[] winCandidates = {
                    "C:\\Program Files\\Git\\usr\\bin\\openssl.exe",
                    "C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe",
                    "C:\\Program Files\\OpenSSL\\bin\\openssl.exe",
                    "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe",
                    "C:\\Program Files (x86)\\OpenSSL-Win32\\bin\\openssl.exe"
            };
            for (String path : winCandidates) {
                Path candidate = Path.of(path);
                if (Files.isRegularFile(candidate)) {
                    return candidate.toAbsolutePath().toString();
                }
            }
        } else {
            String[] posixCandidates = {
                    "/opt/homebrew/opt/openssl@3/bin/openssl",
                    "/opt/homebrew/bin/openssl",
                    "/usr/local/opt/openssl@3/bin/openssl",
                    "/usr/local/bin/openssl",
                    "/usr/bin/openssl"
            };
            for (String path : posixCandidates) {
                Path candidate = Path.of(path);
                if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                    return candidate.toAbsolutePath().toString();
                }
            }
        }
        return null;
    }

    private static String requireOpenSsl() {
        String exe = findOpenSslExecutable();
        if (exe == null) {
            throw new IllegalStateException(
                    "OpenSSL CLI ('openssl') was not found in PATH. "
                            + "Install OpenSSL (Linux: 'apt install openssl' / 'dnf install openssl', "
                            + "macOS: 'brew install openssl', Windows: Git for Windows or 'winget install ShiningLight.OpenSSL.Light'), "
                            + "or configure custom PEM paths (ssl-ca, ssl-cert, ssl-key) in config.toml.");
        }
        return exe;
    }

    private static void assertNotSymlink(Path path) {
        if (path != null && Files.isSymbolicLink(path)) {
            throw new SecurityException("Refusing to use symlinked TLS path: " + path);
        }
    }

    private void assertManagedPathSafe(Path baseDir, Path target) {
        assertNotSymlink(baseDir);
        Path normBase = baseDir.toAbsolutePath().normalize();
        Path normTarget = target.toAbsolutePath().normalize();
        if (!normTarget.startsWith(normBase)) {
            throw new SecurityException("TLS path escapes managed directory: " + normTarget);
        }
        Path current = normBase;
        for (Path part : normBase.relativize(normTarget)) {
            current = current.resolve(part);
            assertNotSymlink(current);
        }
    }

    private static void validateCustomFile(String label, Path path) {
        assertNotSymlink(path);
        Path abs = path.toAbsolutePath().normalize();
        if (!Files.exists(abs, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("Custom " + label + " file does not exist: " + abs);
        }
        if (!Files.isRegularFile(abs, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("Custom " + label + " path is not a regular file: " + abs);
        }
        if (!Files.isReadable(abs)) {
            throw new IllegalArgumentException("Custom " + label + " file is not readable: " + abs);
        }
    }

    private static boolean hasCustomCertConfig(DatabaseConfig config) {
        return !config.getSslCa().isBlank() || !config.getSslCert().isBlank() || !config.getSslKey().isBlank();
    }

    public synchronized TlsBundle ensureDatabaseTls(String dbName, DatabaseConfig config) throws Exception {
        validateDbName(dbName);
        String tlsVersion = validateTlsVersion(config.getTlsVersion());

        if (hasCustomCertConfig(config)) {
            if (config.getSslCa().isBlank() || config.getSslCert().isBlank() || config.getSslKey().isBlank()) {
                throw new IllegalArgumentException(
                        "When using custom TLS certificates for '" + dbName
                                + "', all three of ssl-ca, ssl-cert, and ssl-key must be specified.");
            }
            Path caPath = Path.of(config.getSslCa());
            Path certPath = Path.of(config.getSslCert());
            Path keyPath = Path.of(config.getSslKey());
            validateCustomFile("ssl-ca", caPath);
            validateCustomFile("ssl-cert", certPath);
            validateCustomFile("ssl-key", keyPath);
            return new TlsBundle(
                    caPath.toAbsolutePath().normalize(),
                    certPath.toAbsolutePath().normalize(),
                    keyPath.toAbsolutePath().normalize(),
                    null,
                    null,
                    tlsVersion,
                    true);
        }

        List<String> requiredDisplaySans = buildServerSans(config.getIp(), config.getSslSan());
        Set<String> requiredCanonicalSans = canonicalSanSet(requiredDisplaySans);

        Path caCert = getCaCertPath();
        Path caKey = getCaKeyPath();
        Path clientCert = getSharedClientCertPath();
        Path clientKey = getSharedClientKeyPath();
        Path dbCertsDir = getDbCertsDir(dbName);
        Path serverCert = getDbServerCertPath(dbName);
        Path serverKey = getDbServerKeyPath(dbName);
        Path dbClientCert = getDbClientCertPath(dbName);
        Path dbClientKey = getDbClientKeyPath(dbName);

        assertManagedPathSafe(certsDir, caCert);
        assertManagedPathSafe(certsDir, caKey);
        assertManagedPathSafe(certsDir, clientCert);
        assertManagedPathSafe(certsDir, clientKey);
        assertManagedPathSafe(databasesDir, serverCert);
        assertManagedPathSafe(databasesDir, serverKey);
        assertManagedPathSafe(databasesDir, dbClientCert);
        assertManagedPathSafe(databasesDir, dbClientKey);

        boolean caCreated = false;
        boolean caExists = Files.isRegularFile(caCert, LinkOption.NOFOLLOW_LINKS);
        boolean caKeyExists = Files.isRegularFile(caKey, LinkOption.NOFOLLOW_LINKS);

        String openssl = null;
        if (!caExists || !caKeyExists) {
            if (caExists && !caKeyExists) {
                throw new IllegalStateException(
                        "Found Root CA certificate '" + caCert + "' without its private key '" + caKey
                                + "'. Restore ca-key.pem or remove ca.pem to regenerate the Root CA.");
            }
            openssl = requireOpenSsl();
            generateRootCa(openssl, caCert, caKey);
            caCreated = true;
            System.out.println("[TLS] Generated shared Root CA: " + caCert);
        } else if (!isValidCaCert(caCert, caKey)) {
            System.out.println("[TLS] WARNING: Existing Root CA '" + caCert
                    + "' is invalid, expired, or does not match '" + caKey
                    + "'. Regenerating Root CA and leaf certificates...");
            openssl = requireOpenSsl();
            generateRootCa(openssl, caCert, caKey);
            caCreated = true;
            System.out.println("[TLS] Regenerated shared Root CA: " + caCert);
        } else {
            SecurityUtils.secureDirectory(certsDir);
            SecurityUtils.secureFile(caCert);
            SecurityUtils.secureFile(caKey);
        }

        if (caCreated || !Files.isRegularFile(clientCert, LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(clientKey, LinkOption.NOFOLLOW_LINKS)
                || !isValidLeafCert(clientCert, clientKey, caCert, null)) {
            if (openssl == null) {
                openssl = requireOpenSsl();
            }
            generateClientCert(openssl, caCert, caKey, clientCert, clientKey, "dbc-client");
            System.out.println("[TLS] Generated shared PKCS#8 mTLS client certificate: " + clientCert);
        } else {
            SecurityUtils.secureDirectory(getSharedClientDir());
            SecurityUtils.secureFile(clientCert);
            SecurityUtils.secureFile(clientKey);
        }

        boolean needsServerCert = caCreated
                || !Files.isRegularFile(serverCert, LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(serverKey, LinkOption.NOFOLLOW_LINKS)
                || !isValidLeafCert(serverCert, serverKey, caCert, requiredCanonicalSans);
        if (needsServerCert) {
            if (openssl == null) {
                openssl = requireOpenSsl();
            }
            boolean hadExisting = Files.isRegularFile(serverCert, LinkOption.NOFOLLOW_LINKS);
            generateServerCert(openssl, caCert, caKey, serverCert, serverKey, "dbc-" + dbName, requiredDisplaySans);
            if (hadExisting) {
                System.out.println("[TLS] Updated server certificate SANs/validity for '" + dbName + "': "
                        + String.join(", ", requiredDisplaySans));
            } else {
                System.out.println("[TLS] Generated server certificate for '" + dbName + "': " + serverCert);
            }
        } else {
            SecurityUtils.secureDirectory(dbCertsDir);
            SecurityUtils.secureFile(serverCert);
            SecurityUtils.secureFile(serverKey);
        }

        boolean hasDbClient = Files.isRegularFile(dbClientCert, LinkOption.NOFOLLOW_LINKS)
                || Files.isRegularFile(dbClientKey, LinkOption.NOFOLLOW_LINKS);
        if (hasDbClient) {
            boolean dbClientNeedsRegen = caCreated
                    || !Files.isRegularFile(dbClientCert, LinkOption.NOFOLLOW_LINKS)
                    || !Files.isRegularFile(dbClientKey, LinkOption.NOFOLLOW_LINKS)
                    || !isValidLeafCert(dbClientCert, dbClientKey, caCert, null);
            if (dbClientNeedsRegen) {
                if (openssl == null) {
                    openssl = requireOpenSsl();
                }
                generateClientCert(openssl, caCert, caKey, dbClientCert, dbClientKey, "dbc-client-" + dbName);
                System.out.println("[TLS] Regenerated per-DB PKCS#8 mTLS client certificate for '" + dbName + "': "
                        + dbClientCert);
            } else {
                SecurityUtils.secureFile(dbClientCert);
                SecurityUtils.secureFile(dbClientKey);
            }
        }

        Path effectiveClientCert = hasDbClient ? dbClientCert : clientCert;
        Path effectiveClientKey = hasDbClient ? dbClientKey : clientKey;

        return new TlsBundle(caCert, serverCert, serverKey, effectiveClientCert, effectiveClientKey, tlsVersion, false);
    }

    public synchronized TlsBundle rotateDatabaseTls(String dbName, DatabaseConfig config,
            boolean rotateSharedClient, boolean perDbClient) throws Exception {
        validateDbName(dbName);
        String tlsVersion = validateTlsVersion(config.getTlsVersion());

        if (hasCustomCertConfig(config)) {
            throw new IllegalStateException(
                    "Database '" + dbName + "' uses custom PEM paths (ssl-ca/ssl-cert/ssl-key). "
                            + "Rotate custom certificates externally.");
        }

        String openssl = requireOpenSsl();
        List<String> requiredDisplaySans = buildServerSans(config.getIp(), config.getSslSan());

        Path caCert = getCaCertPath();
        Path caKey = getCaKeyPath();
        Path clientCert = getSharedClientCertPath();
        Path clientKey = getSharedClientKeyPath();
        Path serverCert = getDbServerCertPath(dbName);
        Path serverKey = getDbServerKeyPath(dbName);
        Path dbClientCert = getDbClientCertPath(dbName);
        Path dbClientKey = getDbClientKeyPath(dbName);

        assertManagedPathSafe(certsDir, caCert);
        assertManagedPathSafe(certsDir, caKey);
        assertManagedPathSafe(certsDir, clientCert);
        assertManagedPathSafe(certsDir, clientKey);
        assertManagedPathSafe(databasesDir, serverCert);
        assertManagedPathSafe(databasesDir, serverKey);
        assertManagedPathSafe(databasesDir, dbClientCert);
        assertManagedPathSafe(databasesDir, dbClientKey);

        boolean caRegenerated = false;
        if (!Files.isRegularFile(caCert, LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(caKey, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.isRegularFile(caCert, LinkOption.NOFOLLOW_LINKS)) {
                throw new IllegalStateException("Root CA certificate exists without ca-key.pem: " + caKey);
            }
            generateRootCa(openssl, caCert, caKey);
            caRegenerated = true;
            System.out.println("[TLS] Generated shared Root CA: " + caCert);
        } else if (!isValidCaCert(caCert, caKey)) {
            System.out.println("[TLS] WARNING: Existing Root CA '" + caCert
                    + "' is invalid, expired, or does not match '" + caKey
                    + "'. Regenerating Root CA...");
            generateRootCa(openssl, caCert, caKey);
            caRegenerated = true;
            System.out.println("[TLS] Regenerated shared Root CA: " + caCert);
        }

        generateServerCert(openssl, caCert, caKey, serverCert, serverKey, "dbc-" + dbName, requiredDisplaySans);
        System.out.println("[TLS] Rotated server certificate for '" + dbName
                + (caRegenerated ? "'." : "' (Root CA kept unchanged)."));

        if (rotateSharedClient || caRegenerated || !Files.isRegularFile(clientCert, LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(clientKey, LinkOption.NOFOLLOW_LINKS)
                || !isValidLeafCert(clientCert, clientKey, caCert, null)) {
            generateClientCert(openssl, caCert, caKey, clientCert, clientKey, "dbc-client");
            System.out.println("[TLS] Generated/rotated shared client certificate: " + clientCert);
        }

        Path effectiveClientCert = clientCert;
        Path effectiveClientKey = clientKey;
        if (perDbClient) {
            generateClientCert(openssl, caCert, caKey, dbClientCert, dbClientKey, "dbc-client-" + dbName);
            System.out.println("[TLS] Generated/rotated per-DB PKCS#8 client certificate for '" + dbName + "': "
                    + dbClientCert);
            effectiveClientCert = dbClientCert;
            effectiveClientKey = dbClientKey;
        } else if (Files.isRegularFile(dbClientCert, LinkOption.NOFOLLOW_LINKS)
                || Files.isRegularFile(dbClientKey, LinkOption.NOFOLLOW_LINKS)) {
            if (caRegenerated || !Files.isRegularFile(dbClientCert, LinkOption.NOFOLLOW_LINKS)
                    || !Files.isRegularFile(dbClientKey, LinkOption.NOFOLLOW_LINKS)
                    || !isValidLeafCert(dbClientCert, dbClientKey, caCert, null)) {
                generateClientCert(openssl, caCert, caKey, dbClientCert, dbClientKey, "dbc-client-" + dbName);
                System.out.println("[TLS] Regenerated per-DB PKCS#8 client certificate for '" + dbName + "': "
                        + dbClientCert);
            }
            effectiveClientCert = dbClientCert;
            effectiveClientKey = dbClientKey;
        }

        return new TlsBundle(caCert, serverCert, serverKey, effectiveClientCert, effectiveClientKey, tlsVersion, false);
    }

    public synchronized Path rotateSharedClientCert() throws Exception {
        String openssl = requireOpenSsl();
        Path caCert = getCaCertPath();
        Path caKey = getCaKeyPath();
        Path clientCert = getSharedClientCertPath();
        Path clientKey = getSharedClientKeyPath();

        assertManagedPathSafe(certsDir, caCert);
        assertManagedPathSafe(certsDir, caKey);
        assertManagedPathSafe(certsDir, clientCert);
        assertManagedPathSafe(certsDir, clientKey);

        if (!Files.isRegularFile(caCert, LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(caKey, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.isRegularFile(caCert, LinkOption.NOFOLLOW_LINKS)) {
                throw new IllegalStateException("Root CA certificate exists without ca-key.pem: " + caKey);
            }
            generateRootCa(openssl, caCert, caKey);
            System.out.println("[TLS] Generated shared Root CA: " + caCert);
        } else if (!isValidCaCert(caCert, caKey)) {
            generateRootCa(openssl, caCert, caKey);
            System.out.println("[TLS] Regenerated shared Root CA: " + caCert);
        }

        generateClientCert(openssl, caCert, caKey, clientCert, clientKey, "dbc-client");
        System.out.println("[TLS] Rotated shared PKCS#8 mTLS client certificate: " + clientCert);
        return clientCert;
    }

    public TlsStatus describeDatabaseTlsStatus(String dbName, DatabaseConfig config) {
        String tlsVersion;
        List<String> expectedSans = Collections.emptyList();
        String error = null;
        try {
            tlsVersion = validateTlsVersion(config.getTlsVersion());
            expectedSans = buildServerSans(config.getIp(), config.getSslSan());
        } catch (Exception e) {
            tlsVersion = config.getTlsVersion();
            error = e.getMessage();
        }

        boolean custom = hasCustomCertConfig(config);
        Path caPath = custom
                ? (config.getSslCa().isBlank() ? null : Path.of(config.getSslCa()).toAbsolutePath().normalize())
                : getCaCertPath();
        Path serverCertPath = custom
                ? (config.getSslCert().isBlank() ? null : Path.of(config.getSslCert()).toAbsolutePath().normalize())
                : getDbServerCertPath(dbName);
        Path serverKeyPath = custom
                ? (config.getSslKey().isBlank() ? null : Path.of(config.getSslKey()).toAbsolutePath().normalize())
                : getDbServerKeyPath(dbName);
        Path dbClientCert = getDbClientCertPath(dbName);
        Path dbClientKey = getDbClientKeyPath(dbName);
        Path clientCertPath = custom
                ? null
                : ((Files.isRegularFile(dbClientCert, LinkOption.NOFOLLOW_LINKS)
                        && Files.isRegularFile(dbClientKey, LinkOption.NOFOLLOW_LINKS))
                                ? dbClientCert
                                : getSharedClientCertPath());
        Path clientKeyPath = custom
                ? null
                : (dbClientCert.equals(clientCertPath) ? dbClientKey : getSharedClientKeyPath());

        CertInfo caInfo = safeInspect(caPath);
        CertInfo serverInfo = safeInspect(serverCertPath);
        CertInfo clientInfo = safeInspect(clientCertPath);

        return new TlsStatus(
                dbName,
                config.isSsl(),
                custom,
                tlsVersion,
                config.isRequireSecureTransport(),
                config.isRequireX509(),
                caPath,
                serverCertPath,
                serverKeyPath,
                clientCertPath,
                clientKeyPath,
                caInfo,
                serverInfo,
                clientInfo,
                expectedSans,
                error);
    }

    private static CertInfo safeInspect(Path certPath) {
        if (certPath == null || Files.isSymbolicLink(certPath)
                || !Files.isRegularFile(certPath, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        try {
            return inspectCertificate(certPath);
        } catch (Exception e) {
            return null;
        }
    }

    public static CertInfo inspectCertificate(Path certPath) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert;
        try (InputStream is = Files.newInputStream(certPath)) {
            cert = (X509Certificate) cf.generateCertificate(is);
        }
        List<String> displaySans = new ArrayList<>();
        Set<String> canonicalSans = new LinkedHashSet<>();
        Collection<List<?>> rawSans = cert.getSubjectAlternativeNames();
        if (rawSans != null) {
            for (List<?> entry : rawSans) {
                if (entry.size() < 2 || entry.get(0) == null || entry.get(1) == null) {
                    continue;
                }
                int type = ((Number) entry.get(0)).intValue();
                String val = String.valueOf(entry.get(1));
                if (type == 2) { // dNSName
                    displaySans.add("DNS:" + val);
                    canonicalSans.add(canonicalizeSan("DNS", val));
                } else if (type == 7) { // iPAddress
                    displaySans.add("IP:" + val);
                    canonicalSans.add(canonicalizeSan("IP", val));
                }
            }
        }
        return new CertInfo(
                certPath,
                cert.getSubjectX500Principal().getName(),
                cert.getNotAfter().toInstant(),
                displaySans,
                canonicalSans);
    }

    private static boolean isValidCaCert(Path caCertPath, Path caKeyPath) {
        try {
            if (Files.size(caCertPath) == 0 || Files.size(caKeyPath) == 0) {
                return false;
            }
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate ca;
            try (InputStream cis = Files.newInputStream(caCertPath)) {
                ca = (X509Certificate) cf.generateCertificate(cis);
            }
            if (ca.getBasicConstraints() < 0) {
                return false;
            }
            Instant notAfter = ca.getNotAfter() != null ? ca.getNotAfter().toInstant() : null;
            if (notAfter == null || notAfter.isBefore(Instant.now().plus(RENEW_BEFORE))) {
                return false;
            }
            return keyMatchesCertificate(caKeyPath, caCertPath);
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isValidLeafCert(Path certPath, Path keyPath, Path caCertPath,
            Set<String> requiredCanonicalSans) {
        try {
            if (Files.size(certPath) == 0 || Files.size(keyPath) == 0) {
                return false;
            }
            CertInfo info = inspectCertificate(certPath);
            if (info.notAfter() == null || info.notAfter().isBefore(Instant.now().plus(RENEW_BEFORE))) {
                return false;
            }
            if (requiredCanonicalSans != null && !info.canonicalSans().equals(requiredCanonicalSans)) {
                return false;
            }
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate leaf;
            X509Certificate ca;
            try (InputStream lis = Files.newInputStream(certPath);
                    InputStream cis = Files.newInputStream(caCertPath)) {
                leaf = (X509Certificate) cf.generateCertificate(lis);
                ca = (X509Certificate) cf.generateCertificate(cis);
            }
            leaf.verify(ca.getPublicKey());
            return keyMatchesCertificate(keyPath, certPath);
        } catch (Exception e) {
            return false;
        }
    }

    static boolean keyMatchesCertificate(Path keyPath, Path certPath) {
        try {
            if (Files.size(keyPath) == 0 || Files.size(certPath) == 0) {
                return false;
            }
            String openssl = findOpenSslExecutable();
            if (openssl == null) {
                return true;
            }
            String keyPub = runOpenSslStdout(openssl, "pkey", "-in", keyPath.toString(), "-pubout");
            String certPub = runOpenSslStdout(openssl, "x509", "-in", certPath.toString(), "-pubkey", "-noout");
            return keyPub != null && certPub != null && !keyPub.isEmpty() && keyPub.equals(certPub);
        } catch (Exception e) {
            return false;
        }
    }

    private void generateRootCa(String openssl, Path caCert, Path caKey) throws Exception {
        ensureSecureDir(certsDir);
        Path tmpRawKey = Files.createTempFile(certsDir, ".ca_raw_", ".pem");
        Path tmpKey = Files.createTempFile(certsDir, ".ca_key_", ".pem");
        Path tmpCert = Files.createTempFile(certsDir, ".ca_cert_", ".pem");
        Path tmpCnf = SecurityUtils.createSecureTempFile("dbc_ca_", ".cnf");
        try {
            SecurityUtils.secureFile(tmpRawKey);
            SecurityUtils.secureFile(tmpKey);
            SecurityUtils.secureFile(tmpCert);
            Files.writeString(tmpCnf,
                    "[req]\n"
                            + "distinguished_name = dn\n"
                            + "x509_extensions = v3_ca\n"
                            + "prompt = no\n"
                            + "[dn]\n"
                            + "CN = DBC Root CA\n"
                            + "O = Database Creator\n"
                            + "[v3_ca]\n"
                            + "basicConstraints = critical,CA:TRUE\n"
                            + "keyUsage = critical,keyCertSign,cRLSign\n"
                            + "subjectKeyIdentifier = hash\n"
                            + "authorityKeyIdentifier = keyid:always\n",
                    StandardCharsets.UTF_8);

            runOpenSsl(openssl, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out",
                    tmpRawKey.toString());
            runOpenSsl(openssl, "pkcs8", "-topk8", "-nocrypt", "-in", tmpRawKey.toString(), "-out",
                    tmpKey.toString());
            runOpenSsl(openssl, "req", "-new", "-x509", "-sha384", "-days", String.valueOf(CA_VALIDITY_DAYS),
                    "-key", tmpKey.toString(), "-out", tmpCert.toString(), "-config", tmpCnf.toString());

            atomicReplace(tmpKey, caKey);
            atomicReplace(tmpCert, caCert);
            SecurityUtils.secureFile(caKey);
            SecurityUtils.secureFile(caCert);
        } finally {
            Files.deleteIfExists(tmpRawKey);
            Files.deleteIfExists(tmpKey);
            Files.deleteIfExists(tmpCert);
            Files.deleteIfExists(tmpCnf);
        }
    }

    private void generateServerCert(String openssl, Path caCert, Path caKey, Path certOut, Path keyOut,
            String commonName, List<String> displaySans) throws Exception {
        Path parentDir = certOut.getParent();
        ensureSecureDir(parentDir);
        generateSignedLeaf(
                openssl,
                caCert,
                caKey,
                certOut,
                keyOut,
                commonName,
                "basicConstraints = critical,CA:FALSE\n"
                        + "keyUsage = critical,digitalSignature,keyEncipherment\n"
                        + "extendedKeyUsage = serverAuth\n"
                        + "subjectAltName = " + String.join(",", displaySans) + "\n");
    }

    private void generateClientCert(String openssl, Path caCert, Path caKey, Path certOut, Path keyOut,
            String commonName) throws Exception {
        Path parentDir = certOut.getParent();
        ensureSecureDir(parentDir);
        generateSignedLeaf(
                openssl,
                caCert,
                caKey,
                certOut,
                keyOut,
                commonName,
                "basicConstraints = critical,CA:FALSE\n"
                        + "keyUsage = critical,digitalSignature\n"
                        + "extendedKeyUsage = clientAuth\n");
    }

    private static String randomPositiveSerialHex() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        bytes[0] = (byte) ((bytes[0] & 0x7F) | 0x40);
        return HexFormat.of().withUpperCase().formatHex(bytes);
    }

    private void generateSignedLeaf(String openssl, Path caCert, Path caKey, Path certOut, Path keyOut,
            String commonName, String extensionsBlock) throws Exception {
        Path parentDir = certOut.getParent();
        Path tmpRawKey = Files.createTempFile(parentDir, ".raw_", ".pem");
        Path tmpKey = Files.createTempFile(parentDir, ".key_", ".pem");
        Path tmpCert = Files.createTempFile(parentDir, ".cert_", ".pem");
        Path tmpReqCnf = SecurityUtils.createSecureTempFile("dbc_req_", ".cnf");
        Path tmpExtCnf = SecurityUtils.createSecureTempFile("dbc_ext_", ".cnf");
        Path tmpCsr = SecurityUtils.createSecureTempFile("dbc_leaf_", ".csr");
        Path tmpSrl = SecurityUtils.createSecureTempFile("dbc_srl_", ".srl");
        try {
            SecurityUtils.secureFile(tmpRawKey);
            SecurityUtils.secureFile(tmpKey);
            SecurityUtils.secureFile(tmpCert);
            String safeCn = commonName.replaceAll("[^a-zA-Z0-9._-]", "_");
            if (safeCn.length() > 64) {
                safeCn = safeCn.substring(0, 64);
            }
            Files.writeString(tmpReqCnf,
                    "[req]\n"
                            + "distinguished_name = dn\n"
                            + "prompt = no\n"
                            + "[dn]\n"
                            + "CN = " + safeCn + "\n"
                            + "O = Database Creator\n",
                    StandardCharsets.UTF_8);
            Files.writeString(tmpExtCnf, extensionsBlock, StandardCharsets.UTF_8);
            Files.writeString(tmpSrl, randomPositiveSerialHex() + "\n", StandardCharsets.UTF_8);

            runOpenSsl(openssl, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out",
                    tmpRawKey.toString());
            runOpenSsl(openssl, "pkcs8", "-topk8", "-nocrypt", "-in", tmpRawKey.toString(), "-out",
                    tmpKey.toString());
            runOpenSsl(openssl, "req", "-new", "-sha384", "-key", tmpKey.toString(), "-out", tmpCsr.toString(),
                    "-config", tmpReqCnf.toString());
            runOpenSsl(openssl, "x509", "-req", "-sha384", "-days", String.valueOf(LEAF_VALIDITY_DAYS),
                    "-in", tmpCsr.toString(),
                    "-CA", caCert.toString(),
                    "-CAkey", caKey.toString(),
                    "-CAserial", tmpSrl.toString(),
                    "-out", tmpCert.toString(),
                    "-extfile", tmpExtCnf.toString());

            atomicReplace(tmpKey, keyOut);
            atomicReplace(tmpCert, certOut);
            SecurityUtils.secureFile(keyOut);
            SecurityUtils.secureFile(certOut);
        } finally {
            Files.deleteIfExists(tmpRawKey);
            Files.deleteIfExists(tmpKey);
            Files.deleteIfExists(tmpCert);
            Files.deleteIfExists(tmpReqCnf);
            Files.deleteIfExists(tmpExtCnf);
            Files.deleteIfExists(tmpCsr);
            Files.deleteIfExists(tmpSrl);
        }
    }

    private static void ensureSecureDir(Path dir) throws IOException {
        assertNotSymlink(dir);
        Files.createDirectories(dir);
        SecurityUtils.secureDirectory(dir);
    }

    private static void atomicReplace(Path src, Path target) throws IOException {
        assertNotSymlink(target);
        try {
            Files.move(src, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(src, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void runOpenSsl(String openssl, String... args) throws IOException, InterruptedException {
        List<String> cmd = new ArrayList<>(args.length + 1);
        cmd.add(openssl);
        Collections.addAll(cmd, args);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process proc = pb.start();

        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        Thread drain = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream is = proc.getInputStream()) {
                int r;
                while ((r = is.read(buf)) != -1) {
                    if (captured.size() < 65536) {
                        captured.write(buf, 0, Math.min(r, 65536 - captured.size()));
                    }
                }
            } catch (IOException ignored) {
            }
        }, "dbc-openssl-drain");
        drain.setDaemon(true);
        drain.start();

        boolean finished = proc.waitFor(30, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            drain.join(1000);
            throw new RuntimeException("openssl command timed out: " + (args.length > 0 ? args[0] : ""));
        }
        drain.join(2000);
        if (proc.exitValue() != 0) {
            String details = captured.toString(StandardCharsets.UTF_8).trim();
            throw new RuntimeException("openssl " + (args.length > 0 ? args[0] : "") + " failed (exit "
                    + proc.exitValue() + ")" + (details.isEmpty() ? "" : ": " + details));
        }
    }

    private static String runOpenSslStdout(String openssl, String... args) throws IOException, InterruptedException {
        List<String> cmd = new ArrayList<>(args.length + 1);
        cmd.add(openssl);
        Collections.addAll(cmd, args);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        Process proc = pb.start();

        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        Thread drain = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream is = proc.getInputStream()) {
                int r;
                while ((r = is.read(buf)) != -1) {
                    if (captured.size() < 65536) {
                        captured.write(buf, 0, Math.min(r, 65536 - captured.size()));
                    }
                }
            } catch (IOException ignored) {
            }
        }, "dbc-openssl-stdout");
        drain.setDaemon(true);
        drain.start();

        boolean finished = proc.waitFor(15, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            drain.join(1000);
            return null;
        }
        drain.join(2000);
        if (proc.exitValue() != 0) {
            return null;
        }
        return captured.toString(StandardCharsets.UTF_8).replace("\r\n", "\n").trim();
    }
}
