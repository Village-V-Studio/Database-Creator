package com.villagev.studio.dbc.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.File;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.DateTimeException;
import java.time.ZoneId;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.KeyExchange;
import com.jcraft.jsch.SignatureEdDSA;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;
import net.lingala.zip4j.ZipFile;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.dataformat.toml.TomlMapper;

public class DbcSecurityAndIntegrationTest {

    @Test
    void testTomlConfigLoadingAndStrictPermissions(@TempDir Path tempDir) throws Exception {
        Path cfgPath = tempDir.resolve("config.toml");
        String toml = """
                time-zone = "Europe/Kyiv"
                log-level = "debug"
                logs = false
                backup-type = "server"
                password = "zip_secret"

                [server]
                ip = "10.0.0.2"
                port = 2222
                username = "backup"
                password = "srv_secret"
                remote-folder = "/srv/backups"

                [database.appdb]
                ip = "::1"
                port = 3310
                username = "app_user"
                password = "db_secret"
                auto-start = true
                auto-backup = true
                backup-interval = 6
                max-local-backups = 5
                """;
        Files.writeString(cfgPath, toml);
        SecurityUtils.secureFile(cfgPath);

        if (cfgPath.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(cfgPath);
            assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms);
        }

        var mapper = TomlMapper.builder()
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .build();
        AppConfig appCfg = mapper.readValue(cfgPath.toFile(), AppConfig.class);
        assertEquals("Europe/Kyiv", appCfg.getTimeZone());
        assertEquals("debug", appCfg.getLogLevel());
        assertFalse(appCfg.isLogs());
        assertEquals("server", appCfg.getBackupType());
        assertEquals("zip_secret", new String(appCfg.getPassword()));
        assertEquals(1, appCfg.getDatabases().size());
        DatabaseConfig dbCfg = appCfg.getDatabases().get("appdb");
        assertNotNull(dbCfg);
        assertEquals("::1", dbCfg.getIp());
        assertEquals(3310, dbCfg.getPort());
        assertTrue(dbCfg.isAutoStart());
        assertEquals(5, dbCfg.getMaxLocalBackups());
        assertFalse(dbCfg.isSsl());
        assertEquals("TLSv1.3", dbCfg.getTlsVersion());
        assertTrue(dbCfg.isRequireSecureTransport());
        assertFalse(dbCfg.isRequireX509());
        assertEquals("", dbCfg.getSslSan());

        // TLS round-trip + replace + archive redaction
        dbCfg.setSsl(true);
        dbCfg.setTlsVersion("TLSv1.2,TLSv1.3");
        dbCfg.setRequireSecureTransport(true);
        dbCfg.setRequireX509(true);
        dbCfg.setSslSan("IP:203.0.113.10,DNS:db.example.com");
        dbCfg.setSslCa("/tmp/ca.pem");
        dbCfg.setSslCert("/tmp/cert.pem");
        dbCfg.setSslKey("/tmp/key.pem");

        String formatted = com.villagev.studio.dbc.config.Manager.formatDatabaseToml("appdb", dbCfg);
        String replaced = com.villagev.studio.dbc.config.Manager.replaceDatabaseSectionInToml(toml, "appdb", formatted);
        AppConfig reparsed = mapper.readValue(replaced, AppConfig.class);
        DatabaseConfig reparsedDb = reparsed.getDatabases().get("appdb");
        assertTrue(reparsedDb.isSsl());
        assertEquals("TLSv1.2,TLSv1.3", reparsedDb.getTlsVersion());
        assertTrue(reparsedDb.isRequireX509());
        assertEquals("IP:203.0.113.10,DNS:db.example.com", reparsedDb.getSslSan());
        assertEquals("/tmp/ca.pem", reparsedDb.getSslCa());
        assertEquals("/tmp/cert.pem", reparsedDb.getSslCert());
        assertEquals("/tmp/key.pem", reparsedDb.getSslKey());

        String archived = com.villagev.studio.dbc.config.Manager.formatDatabaseArchiveToml("appdb", dbCfg);
        assertTrue(archived.contains("ssl = true"));
        assertTrue(archived.contains("require-x509 = true"));
        assertTrue(archived.contains("ssl-san = \"IP:203.0.113.10,DNS:db.example.com\""));
        assertTrue(archived.contains("ssl-key = \"\""));
        assertFalse(archived.contains("/tmp/key.pem"));
        assertFalse(archived.contains("db_secret"));
    }

    @Test
    void testWriteMyCnfAndSqlEscapingPreventInjection(@TempDir Path tempDir) throws Exception {
        Path cnf = tempDir.resolve("test.cnf");
        char[] pw = "a\"b\\c\nd\re".toCharArray();
        SecurityUtils.writeMyCnf(cnf, pw);
        String content = Files.readString(cnf);
        assertEquals("[client]\npassword=\"a\\\"b\\\\c\\nd\\re\"\n", content);
        assertEquals(2, content.split("\n").length);

        Path cnfSsl = tempDir.resolve("test_ssl.cnf");
        Path fakeCa = tempDir.resolve("ca.pem");
        SecurityUtils.writeMyCnf(cnfSsl, pw, fakeCa, false);
        String sslCnfContent = Files.readString(cnfSsl);
        assertTrue(sslCnfContent.contains("ssl-ca=\""));
        assertTrue(sslCnfContent.contains("ssl-verify-server-cert=0\n"));

        StringBuilder sql = new StringBuilder();
        SecurityUtils.appendSqlEscaped(sql, "x'y\\z\n1\r2\0".toCharArray());
        assertEquals("x''y\\\\z\\n1\\r2\\0", sql.toString());

        StringBuilder bootstrapSql = new StringBuilder();
        DatabaseManager.writeBootstrapSql(bootstrapSql, "mydb", "app_u", "Sec'ret\\1".toCharArray(), "127.0.0.1");
        String bootstrapText = bootstrapSql.toString();
        assertTrue(bootstrapText.startsWith("FLUSH PRIVILEGES;\n"));
        assertTrue(bootstrapText.contains("IDENTIFIED BY 'Sec''ret\\\\1' REQUIRE NONE;\n"));
        assertFalse(bootstrapText.contains("IDENTIFIED VIA mysql_native_password"));

        StringBuilder mtlsSql = new StringBuilder();
        DatabaseManager.writeBootstrapSql(mtlsSql, "mydb", "app_u", "Sec'ret\\1".toCharArray(), "127.0.0.1",
                true, true, true);
        String mtlsText = mtlsSql.toString();
        assertTrue(mtlsText.contains("'root'@'localhost' IDENTIFIED BY 'Sec''ret\\\\1' REQUIRE NONE;"));
        assertTrue(mtlsText.contains("'app_u'@'127.0.0.1' IDENTIFIED BY 'Sec''ret\\\\1' REQUIRE X509;"));

        StringBuilder sslOnlySql = new StringBuilder();
        DatabaseManager.writeBootstrapSql(sslOnlySql, "mydb", "app_u", "Sec'ret\\1".toCharArray(), "127.0.0.1",
                true, true, false);
        assertTrue(sslOnlySql.toString().contains("'app_u'@'127.0.0.1' IDENTIFIED BY 'Sec''ret\\\\1' REQUIRE SSL;"));
        assertFalse(sslOnlySql.toString().contains("'app_u'@'%'"));

        // Non-loopback bind IP (e.g. WireGuard / LAN) automatically grants '%' when allowed-hosts is empty
        StringBuilder lanSql = new StringBuilder();
        DatabaseManager.writeBootstrapSql(lanSql, "mydb", "app_u", "pw".toCharArray(), "10.0.0.2",
                true, true, true, "");
        assertTrue(lanSql.toString().contains("'app_u'@'%' IDENTIFIED BY 'pw' REQUIRE X509;"));

        // Explicit allowed-hosts grants only listed hosts (+ local) and revokes stale hosts
        StringBuilder restrictedSql = new StringBuilder();
        DatabaseManager.writeBootstrapSql(restrictedSql, "mydb", "app_u", "pw".toCharArray(), "10.0.0.2",
                true, true, true, "10.0.0.1,192.168.1.%");
        String restrictedText = restrictedSql.toString();
        assertTrue(restrictedText.contains("'app_u'@'10.0.0.1' IDENTIFIED BY 'pw' REQUIRE X509;"));
        assertTrue(restrictedText.contains("'app_u'@'192.168.1.%' IDENTIFIED BY 'pw' REQUIRE X509;"));
        assertFalse(restrictedText.contains("'app_u'@'%'"));
        assertTrue(restrictedText.contains("DELETE FROM mysql.global_priv WHERE User='app_u' AND Host NOT IN ("));
        assertTrue(restrictedText.contains("DELETE FROM mysql.db WHERE User='app_u' AND Host NOT IN ("));

        StringBuilder prevUserSql = new StringBuilder();
        DatabaseManager.writeBootstrapSql(prevUserSql, "mydb", "app_u", "pw".toCharArray(), "127.0.0.1",
                false, true, false, "", "old_app_u");
        assertTrue(prevUserSql.toString().contains("DELETE FROM mysql.global_priv WHERE User='old_app_u';"));
        assertTrue(prevUserSql.toString().contains("DELETE FROM mysql.db WHERE User='old_app_u';"));

        StringBuilder sameUserSql = new StringBuilder();
        DatabaseManager.writeBootstrapSql(sameUserSql, "mydb", "app_u", "pw".toCharArray(), "127.0.0.1",
                false, true, false, "", "app_u");
        assertFalse(sameUserSql.toString().contains("DELETE FROM mysql.global_priv WHERE User='app_u';"));

        StringBuilder prevRootSql = new StringBuilder();
        DatabaseManager.writeBootstrapSql(prevRootSql, "mydb", "app_u", "pw".toCharArray(), "127.0.0.1",
                false, true, false, "", "root");
        assertFalse(prevRootSql.toString().contains("DELETE FROM mysql.global_priv WHERE User='root';"));
    }

    @Test
    void testTlsManagerCertGenerationSanUpdatePermissionsAndSymlinkRefusal(@TempDir Path tempDir) throws Exception {
        TlsManager tm = new TlsManager(tempDir.resolve("certs"), tempDir.resolve("databases"));
        DatabaseConfig cfg = new DatabaseConfig();
        cfg.setIp("127.0.0.1");
        cfg.setSsl(true);
        cfg.setTlsVersion("TLSv1.3");
        cfg.setRequireX509(true);
        cfg.setSslSan("IP:203.0.113.10,DNS:db.example.com");

        assertThrows(IllegalArgumentException.class, () -> TlsManager.validateTlsVersion("TLSv1.0"));
        assertEquals("TLSv1.2,TLSv1.3", TlsManager.validateTlsVersion("tlsv1.2, TLSv1.3"));

        TlsManager.TlsBundle bundle1 = tm.ensureDatabaseTls("alpha", cfg);
        assertTrue(Files.isRegularFile(bundle1.caPath()));
        assertTrue(Files.isRegularFile(bundle1.clientCertPath()));
        assertTrue(Files.isRegularFile(bundle1.clientKeyPath()));
        assertTrue(Files.isRegularFile(bundle1.serverCertPath()));
        assertTrue(Files.isRegularFile(bundle1.serverKeyPath()));

        String clientKeyPem = Files.readString(bundle1.clientKeyPath());
        assertTrue(clientKeyPem.startsWith("-----BEGIN PRIVATE KEY-----"), "Client key must be PKCS#8 PEM");

        if (bundle1.clientKeyPath().getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Set<PosixFilePermission> expected = Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
            assertEquals(expected, Files.getPosixFilePermissions(tm.getCaKeyPath()));
            assertEquals(expected, Files.getPosixFilePermissions(bundle1.clientKeyPath()));
            assertEquals(expected, Files.getPosixFilePermissions(bundle1.serverKeyPath()));
        }

        TlsManager.CertInfo srvInfo = TlsManager.inspectCertificate(bundle1.serverCertPath());
        assertNotNull(srvInfo.notAfter());
        assertTrue(srvInfo.canonicalSans().contains(TlsManager.canonicalizeSan("DNS", "localhost")));
        assertTrue(srvInfo.canonicalSans().contains(TlsManager.canonicalizeSan("IP", "127.0.0.1")));
        assertTrue(srvInfo.canonicalSans().contains(TlsManager.canonicalizeSan("IP", "::1")));
        assertTrue(srvInfo.canonicalSans().contains(TlsManager.canonicalizeSan("IP", "203.0.113.10")));
        assertTrue(srvInfo.canonicalSans().contains(TlsManager.canonicalizeSan("DNS", "db.example.com")));

        // Calling again with unchanged SANs must NOT regenerate server-cert.pem (verifies ::1 canonicalization)
        String srvBefore = Files.readString(bundle1.serverCertPath());
        String caBefore = Files.readString(bundle1.caPath());
        tm.ensureDatabaseTls("alpha", cfg);
        assertEquals(srvBefore, Files.readString(bundle1.serverCertPath()));
        assertEquals(caBefore, Files.readString(bundle1.caPath()));

        // Updating ssl-san must automatically regenerate server-cert.pem while preserving ca.pem
        cfg.setSslSan("IP:203.0.113.20,DNS:db2.example.com");
        tm.ensureDatabaseTls("alpha", cfg);
        String srvAfter = Files.readString(bundle1.serverCertPath());
        assertNotEquals(srvBefore, srvAfter);
        assertEquals(caBefore, Files.readString(bundle1.caPath()));
        TlsManager.CertInfo srvInfo2 = TlsManager.inspectCertificate(bundle1.serverCertPath());
        assertTrue(srvInfo2.canonicalSans().contains(TlsManager.canonicalizeSan("IP", "203.0.113.20")));
        assertTrue(srvInfo2.canonicalSans().contains(TlsManager.canonicalizeSan("DNS", "db2.example.com")));

        // Rotation preserves Root CA and creates optional per-DB client cert with distinct positive serial
        java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");
        java.math.BigInteger serialBefore;
        try (java.io.InputStream is = Files.newInputStream(bundle1.serverCertPath())) {
            serialBefore = ((java.security.cert.X509Certificate) cf.generateCertificate(is)).getSerialNumber();
        }
        TlsManager.TlsBundle rotated = tm.rotateDatabaseTls("alpha", cfg, false, true);
        assertEquals(caBefore, Files.readString(rotated.caPath()));
        assertTrue(Files.isRegularFile(tm.getDbClientCertPath("alpha")));
        java.math.BigInteger serialAfter;
        try (java.io.InputStream is = Files.newInputStream(rotated.serverCertPath())) {
            serialAfter = ((java.security.cert.X509Certificate) cf.generateCertificate(is)).getSerialNumber();
        }
        assertTrue(serialBefore.signum() > 0 && serialAfter.signum() > 0, "Serial numbers must be positive");
        assertNotEquals(serialBefore, serialAfter, "Rotated certificate must have a unique random serial number");

        // Key-certificate mismatch detection & automatic recovery
        assertTrue(TlsManager.keyMatchesCertificate(bundle1.serverKeyPath(), bundle1.serverCertPath()));
        Files.copy(bundle1.clientKeyPath(), bundle1.serverKeyPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        assertFalse(TlsManager.keyMatchesCertificate(bundle1.serverKeyPath(), bundle1.serverCertPath()));
        tm.ensureDatabaseTls("alpha", cfg);
        assertTrue(TlsManager.keyMatchesCertificate(bundle1.serverKeyPath(), bundle1.serverCertPath()));

        // Shared client cert standalone rotation preserves CA
        String sharedClientBefore = Files.readString(tm.getSharedClientCertPath());
        tm.rotateSharedClientCert();
        assertNotEquals(sharedClientBefore, Files.readString(tm.getSharedClientCertPath()));
        assertEquals(caBefore, Files.readString(tm.getCaCertPath()));
        assertTrue(TlsManager.keyMatchesCertificate(tm.getSharedClientKeyPath(), tm.getSharedClientCertPath()));

        // Corrupted/empty Root CA triggers automatic CA + server + shared & per-DB client recovery
        String dbClientBefore = Files.readString(tm.getDbClientCertPath("alpha"));
        Files.writeString(tm.getCaCertPath(), "");
        TlsManager.TlsBundle recovered = tm.ensureDatabaseTls("alpha", cfg);
        assertNotEquals(caBefore, Files.readString(tm.getCaCertPath()));
        assertNotEquals(dbClientBefore, Files.readString(tm.getDbClientCertPath("alpha")));
        assertEquals(tm.getDbClientCertPath("alpha"), recovered.clientCertPath());
        assertTrue(TlsManager.keyMatchesCertificate(tm.getCaKeyPath(), tm.getCaCertPath()));
        assertTrue(TlsManager.keyMatchesCertificate(bundle1.serverKeyPath(), bundle1.serverCertPath()));
        assertTrue(TlsManager.keyMatchesCertificate(tm.getDbClientKeyPath("alpha"), tm.getDbClientCertPath("alpha")));

        // Symlink refusal for custom PEM paths
        if (!BinaryManager.isWindows()) {
            Path link = tempDir.resolve("ca-link.pem");
            Files.createSymbolicLink(link, bundle1.caPath());
            DatabaseConfig symCfg = new DatabaseConfig();
            symCfg.setSsl(true);
            symCfg.setSslCa(link.toString());
            symCfg.setSslCert(bundle1.serverCertPath().toString());
            symCfg.setSslKey(bundle1.serverKeyPath().toString());
            assertThrows(SecurityException.class, () -> tm.ensureDatabaseTls("alpha", symCfg));
        }
    }

    @Test
    void testResolveConnectHostIpv4AndIpv6() {
        assertEquals("127.0.0.1", DatabaseManager.resolveConnectHost("0.0.0.0"));
        assertEquals("127.0.0.1", DatabaseManager.resolveConnectHost("%"));
        assertEquals("127.0.0.1", DatabaseManager.resolveConnectHost("localhost"));
        assertEquals("127.0.0.1", DatabaseManager.resolveConnectHost("127.0.0.1"));
        assertEquals("::1", DatabaseManager.resolveConnectHost("::"));
        assertEquals("::1", DatabaseManager.resolveConnectHost("::1"));
        assertEquals("::1", DatabaseManager.resolveConnectHost("[::1]"));
        assertEquals("::1", DatabaseManager.normalizeBindAddress("[::1]"));
        assertEquals("192.168.1.25", DatabaseManager.resolveConnectHost("192.168.1.25"));
    }

    @Test
    void testJschModernAlgorithmsLoad() throws Exception {
        String edClass = JSch.getConfig("ssh-ed25519");
        SignatureEdDSA sig = (SignatureEdDSA) Class.forName(edClass).getDeclaredConstructor().newInstance();
        sig.init();

        String kexClass = JSch.getConfig("curve25519-sha256");
        Class<?> cls = Class.forName(kexClass);
        assertTrue(KeyExchange.class.isAssignableFrom(cls));
    }

    @Test
    void testResolveZoneIdLocalAndIana() {
        ZoneId sysZone = ZoneId.systemDefault();
        assertEquals(sysZone, LogManager.resolveZoneId("local"));
        assertEquals(sysZone, LogManager.resolveZoneId("LOCAL"));
        assertEquals(sysZone, LogManager.resolveZoneId(null));
        assertEquals(ZoneId.of("UTC"), LogManager.resolveZoneId("UTC"));
        assertEquals(ZoneId.of("Europe/Kyiv"), LogManager.resolveZoneId("Europe/Kyiv"));
        assertThrows(DateTimeException.class, () -> LogManager.resolveZoneId("Invalid/Timezone_XYZ"));
    }

    @Test
    void testLongDbNameTlsCnSocketPathAndIdentifierValidation(@TempDir Path tempDir) throws Exception {
        TlsManager tm = new TlsManager(tempDir.resolve("certs"), tempDir.resolve("databases"));
        DatabaseConfig cfg = new DatabaseConfig();
        cfg.setIp("127.0.0.1");
        cfg.setSsl(true);
        cfg.setTlsVersion("TLSv1.3");
        cfg.setRequireX509(true);

        String longName = "a".repeat(58);
        TlsManager.TlsBundle bundle = tm.rotateDatabaseTls(longName, cfg, false, true);
        assertTrue(Files.isRegularFile(bundle.serverCertPath()));
        assertTrue(Files.isRegularFile(tm.getDbClientCertPath(longName)));

        assertThrows(IllegalArgumentException.class, () -> TlsManager.validateDbName("b".repeat(65)));

        if (!BinaryManager.isWindows()) {
            Path sock = SecurityUtils.resolveUnixSocketPath(3306, "c".repeat(64));
            assertTrue(sock.toString().length() <= 96, "Socket path exceeds 96 bytes: " + sock);
        }
    }

    @Test
    void testVersionFileMatchesPomRevision() throws Exception {
        String version = Files.readString(Path.of("..", "VERSION")).trim();
        assertTrue(version.matches("^\\d+\\.\\d+(\\.\\d+)?(-[a-zA-Z0-9.]+)?$"),
                "Invalid semantic version in VERSION: " + version);
        String pom = Files.readString(Path.of("pom.xml"));
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("<revision>([^<]+)</revision>")
                .matcher(pom);
        assertTrue(m.find(), "Missing <revision> element in java/pom.xml");
        assertEquals(version, m.group(1).trim(), "VERSION file and java/pom.xml <revision> must match");
    }

    @Test
    void testEmbeddedMariaDbAuthHardeningBackupAndPasswordRotation(@TempDir Path tempDir) throws Exception {
        String javaBin = Path.of(System.getProperty("java.home"), "bin",
                BinaryManager.isWindows() ? "java.exe" : "java").toString();
        String cp = System.getProperty("java.class.path");

        ProcessBuilder pb = new ProcessBuilder(
                javaBin,
                "-cp", cp,
                IntegrationRunner.class.getName(),
                tempDir.toAbsolutePath().toString());
        pb.directory(tempDir.toFile());
        pb.inheritIO();
        Process p = pb.start();
        boolean finished = p.waitFor(180, TimeUnit.SECONDS);
        if (!finished) {
            p.destroyForcibly();
            fail("Embedded MariaDB integration test timed out");
        }
        assertEquals(0, p.exitValue(), "Embedded MariaDB integration runner failed");
    }

    public static class IntegrationRunner {
        public static void main(String[] args) throws Exception {
            Path workDir = Path.of(args[0]);
            int freePort;
            try (ServerSocket ss = new ServerSocket(0)) {
                freePort = ss.getLocalPort();
            }

            AppConfig appCfg = new AppConfig();
            appCfg.setPassword("AesBackupPass!2026".toCharArray());

            DatabaseConfig dbCfg = new DatabaseConfig();
            dbCfg.setIp("127.0.0.1");
            dbCfg.setPort(freePort);
            dbCfg.setUsername("app_user");
            dbCfg.setPassword("Init\"Pass'123!".toCharArray());

            DatabaseManager dbManager = new DatabaseManager(appCfg);
            BackupManager backupManager = new BackupManager(dbManager);
            try {
                if (!dbManager.startDatabase("testdb", dbCfg)) {
                    throw new AssertionError("Failed to start testdb");
                }

                String ext = BinaryManager.isWindows() ? ".exe" : "";
                File mysqlExe = new File(new File(dbManager.getBinariesDir(), "bin"), "mariadb" + ext);
                if (!mysqlExe.exists()) {
                    mysqlExe = new File(new File(dbManager.getBinariesDir(), "bin"), "mysql" + ext);
                }

                // 1. Unauthenticated root login must fail
                int rootNoPwRc = runMysql(mysqlExe, dbManager.getBinariesDir(), freePort, "root", null, "SELECT 1;");
                if (rootNoPwRc == 0) {
                    throw new AssertionError("Unauthenticated root login succeeded unexpectedly!");
                }

                // 2. Unauthenticated system user login must fail
                String sysUser = System.getProperty("user.name", "root");
                if (!sysUser.equalsIgnoreCase("root") && !sysUser.equalsIgnoreCase("app_user")) {
                    int sysNoPwRc = runMysql(mysqlExe, dbManager.getBinariesDir(), freePort, sysUser, null, "SELECT 1;");
                    if (sysNoPwRc == 0) {
                        throw new AssertionError("Unauthenticated system user login succeeded unexpectedly!");
                    }
                }

                // 3. Authenticated app_user login works and lacks SUPER/SHUTDOWN
                int appRc = runMysql(mysqlExe, dbManager.getBinariesDir(), freePort, "app_user",
                        "Init\"Pass'123!".toCharArray(), "USE testdb; SELECT 1;");
                if (appRc != 0) {
                    throw new AssertionError("Authenticated app_user login failed with rc=" + appRc);
                }
                String grants = runMysqlCapture(mysqlExe, dbManager.getBinariesDir(), freePort, "app_user",
                        "Init\"Pass'123!".toCharArray(), "SHOW GRANTS FOR CURRENT_USER();");
                if (grants.contains("SUPER") || grants.contains("SHUTDOWN")) {
                    throw new AssertionError("app_user unexpectedly has SUPER/SHUTDOWN privileges: " + grants);
                }

                // 4. Backup works and produces valid AES-256 encrypted zip
                if (!backupManager.runBackup("testdb", dbCfg, appCfg, true)) {
                    throw new AssertionError("runBackup failed");
                }
                File backupsDir = workDir.resolve("backups").toFile();
                File[] zips = backupsDir.listFiles((d, n) -> n.startsWith("testdb_") && n.endsWith(".zip"));
                if (zips == null || zips.length != 1) {
                    throw new AssertionError("Expected 1 backup zip");
                }
                Path extracted = workDir.resolve("extracted_backup");
                Files.createDirectories(extracted);
                try (ZipFile zf = new ZipFile(zips[0], "AesBackupPass!2026".toCharArray())) {
                    if (!zf.isEncrypted()) {
                        throw new AssertionError("Backup zip is not encrypted");
                    }
                    zf.extractAll(extracted.toAbsolutePath().toString());
                }

                // 5. Stop database cleanly
                dbManager.stopDatabase("testdb");
                if (dbManager.isRunning("testdb")) {
                    throw new AssertionError("testdb is still running after stopDatabase");
                }

                // 6. Restart with rotated password and verify --init-file updates it
                dbCfg.setPassword("RotatedPass456!".toCharArray());
                if (!dbManager.startDatabase("testdb", dbCfg)) {
                    throw new AssertionError("Failed to restart testdb with rotated password");
                }
                int oldPwRc = runMysql(mysqlExe, dbManager.getBinariesDir(), freePort, "app_user",
                        "Init\"Pass'123!".toCharArray(), "SELECT 1;");
                if (oldPwRc == 0) {
                    throw new AssertionError("Old password still works after rotation!");
                }
                int newPwRc = runMysql(mysqlExe, dbManager.getBinariesDir(), freePort, "app_user",
                        "RotatedPass456!".toCharArray(), "USE testdb; SELECT 1;");
                if (newPwRc != 0) {
                    throw new AssertionError("New rotated password failed with rc=" + newPwRc);
                }

                // 7. Partial initialization crash recovery (.dbc_initializing marker)
                dbManager.stopDatabase("testdb");
                Path crashDir = workDir.resolve("databases").resolve("crashtest");
                Files.createDirectories(crashDir.resolve("mysql"));
                Files.writeString(crashDir.resolve("mysql").resolve("broken_partial.txt"), "corrupt");
                Files.writeString(crashDir.resolve(DatabaseManager.INIT_MARKER_NAME), "initializing\n");
                DatabaseConfig crashCfg = new DatabaseConfig();
                crashCfg.setPort(freePort);
                crashCfg.setPassword("CrashRecover!1".toCharArray());
                if (!dbManager.startDatabase("crashtest", crashCfg)) {
                    throw new AssertionError("Failed to recover crashed partial DB initialization");
                }
                if (Files.exists(crashDir.resolve(DatabaseManager.INIT_MARKER_NAME))
                        || Files.exists(workDir.resolve("databases")
                                .resolve(DatabaseManager.INIT_MARKER_NAME + "_crashtest"))
                        || Files.exists(crashDir.resolve("mysql").resolve("broken_partial.txt"))) {
                    throw new AssertionError("Crash recovery marker or partial file remained after recovery");
                }
                dbManager.stopDatabase("crashtest");

                // 8. End-to-end TLS 1.3 + mTLS (REQUIRE X509) verification
                DatabaseConfig tlsCfg = new DatabaseConfig();
                tlsCfg.setIp("127.0.0.1");
                tlsCfg.setPort(freePort);
                tlsCfg.setUsername("app_mtls");
                tlsCfg.setPassword("MtlsPass!2026".toCharArray());
                tlsCfg.setSsl(true);
                tlsCfg.setTlsVersion("TLSv1.3");
                tlsCfg.setRequireSecureTransport(true);
                tlsCfg.setRequireX509(true);

                if (!dbManager.startDatabase("mtlsdb", tlsCfg)) {
                    throw new AssertionError("Failed to start TLS 1.3 + mTLS database");
                }
                Path caPem = dbManager.getTlsManager().getCaCertPath();
                Path clientCert = dbManager.getTlsManager().getSharedClientCertPath();
                Path clientKey = dbManager.getTlsManager().getSharedClientKeyPath();

                // 8a. Plain TCP (--skip-ssl) must be rejected
                int plainRc = runMysqlWithArgs(mysqlExe, dbManager.getBinariesDir(), freePort, "app_mtls",
                        "MtlsPass!2026".toCharArray(), "SELECT 1;", "--skip-ssl");
                if (plainRc == 0) {
                    throw new AssertionError("Plaintext TCP connection succeeded with require_secure_transport=ON");
                }

                // 8b. TLS without client cert must be rejected (REQUIRE X509)
                int noCertRc = runMysqlWithArgs(mysqlExe, dbManager.getBinariesDir(), freePort, "app_mtls",
                        "MtlsPass!2026".toCharArray(), "SELECT 1;", "--ssl-ca=" + caPem);
                if (noCertRc == 0) {
                    throw new AssertionError("TLS connection without client cert succeeded with REQUIRE X509");
                }

                // 8c. mTLS with CA + client cert + client key must succeed with TLSv1.3
                verifyJavaTls13MtlsHandshake(freePort, caPem, clientCert, clientKey);
                if (!BinaryManager.isWindows()) {
                    String sslStatus = runMysqlCaptureWithArgs(mysqlExe, dbManager.getBinariesDir(), freePort, "app_mtls",
                            "MtlsPass!2026".toCharArray(), "SHOW STATUS LIKE 'Ssl_version';",
                            "--ssl-ca=" + caPem, "--ssl-cert=" + clientCert, "--ssl-key=" + clientKey);
                    if (!sslStatus.contains("TLSv1.3")) {
                        throw new AssertionError("Expected TLSv1.3 session, got: " + sslStatus);
                    }
                }

                // 8d. Logical backup of running TLS+mTLS database must succeed
                if (!backupManager.runBackup("mtlsdb", tlsCfg, appCfg, true)) {
                    throw new AssertionError("Backup of TLS 1.3 + mTLS database failed");
                }

                // 8e. TCP + ssl-ca dump path (Windows simulation) must succeed
                File dumpExe = new File(new File(dbManager.getBinariesDir(), "bin"), "mariadb-dump" + ext);
                if (!dumpExe.exists()) {
                    dumpExe = new File(new File(dbManager.getBinariesDir(), "bin"), "mysqldump" + ext);
                }
                Path tcpCnf = SecurityUtils.createSecureTempFile("test_tcp_tls_", ".cnf");
                try {
                    SecurityUtils.writeMyCnf(tcpCnf, "MtlsPass!2026".toCharArray(), caPem, false);
                    ProcessBuilder dumpPb = new ProcessBuilder(
                            dumpExe.getAbsolutePath(),
                            "--defaults-file=" + tcpCnf.toAbsolutePath(),
                            "--protocol=tcp", "-h", "127.0.0.1", "-P", String.valueOf(freePort),
                            "-u", "root", "mtlsdb");
                    BinaryManager.configureLibraryEnvironment(dumpPb.environment(), dbManager.getBinariesDir());
                    dumpPb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                    Process dp = dumpPb.start();
                    byte[] dumpErr = dp.getErrorStream().readAllBytes();
                    if (!dp.waitFor(15, TimeUnit.SECONDS) || dp.exitValue() != 0) {
                        throw new AssertionError("TCP+TLS root dump failed: "
                                + new String(dumpErr, java.nio.charset.StandardCharsets.UTF_8).trim());
                    }
                } finally {
                    Files.deleteIfExists(tcpCnf);
                }

                // 8f. Failed remote upload tracks pending upload without wiping local backups
                AppConfig failUploadCfg = new AppConfig();
                failUploadCfg.setBackupType("server");
                failUploadCfg.setPassword("AesBackupPass!2026".toCharArray());
                // Leave server ip/username empty so upload deterministically fails cleanly offline
                tlsCfg.setMaxLocalBackups(2);
                File oldZip = backupsDir.toPath().resolve("mtlsdb_2025-01-01_00-00-00_1.zip").toFile();
                Files.writeString(oldZip.toPath(), "old");
                oldZip.setLastModified(1700000000000L);
                if (backupManager.runBackup("mtlsdb", tlsCfg, failUploadCfg, true)) {
                    throw new AssertionError("Expected runBackup to return false when remote upload fails");
                }
                if (!backupManager.hasPendingUpload("mtlsdb")) {
                    throw new AssertionError("Expected hasPendingUpload('mtlsdb') to be true after failed upload");
                }
                if (backupManager.getLatestBackupTime("mtlsdb") == null) {
                    throw new AssertionError("Expected getLatestBackupTime('mtlsdb') to detect latest backup");
                }
                if (backupManager.retryPendingUpload("mtlsdb", failUploadCfg)) {
                    throw new AssertionError("Expected retryPendingUpload to fail while server config is incomplete");
                }
                failUploadCfg.setBackupType("local");
                if (!backupManager.retryPendingUpload("mtlsdb", failUploadCfg)
                        || backupManager.hasPendingUpload("mtlsdb")) {
                    throw new AssertionError("Expected retryPendingUpload to succeed and clear pending flag");
                }

                dbManager.stopDatabase("mtlsdb");
                if (dbManager.isRunning("mtlsdb")) {
                    throw new AssertionError("mtlsdb is still running after stopDatabase");
                }
            } finally {
                dbManager.stopAll();
            }
        }

        private static void verifyJavaTls13MtlsHandshake(int port, Path caPem, Path clientCertPem, Path clientKeyPem)
                throws Exception {
            var cf = java.security.cert.CertificateFactory.getInstance("X.509");
            java.security.cert.X509Certificate caCert;
            java.security.cert.X509Certificate clientCert;
            try (var caIn = Files.newInputStream(caPem);
                    var certIn = Files.newInputStream(clientCertPem)) {
                caCert = (java.security.cert.X509Certificate) cf.generateCertificate(caIn);
                clientCert = (java.security.cert.X509Certificate) cf.generateCertificate(certIn);
            }
            String keyPem = Files.readString(clientKeyPem, java.nio.charset.StandardCharsets.UTF_8)
                    .replace("-----BEGIN PRIVATE KEY-----", "")
                    .replace("-----END PRIVATE KEY-----", "")
                    .replaceAll("\\s+", "");
            byte[] keyDer = java.util.Base64.getDecoder().decode(keyPem);
            var privateKey = java.security.KeyFactory.getInstance("EC")
                    .generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(keyDer));

            char[] storePass = "changeit".toCharArray();
            var trustStore = java.security.KeyStore.getInstance("PKCS12");
            trustStore.load(null, storePass);
            trustStore.setCertificateEntry("ca", caCert);
            var tmf = javax.net.ssl.TrustManagerFactory.getInstance(
                    javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trustStore);

            var keyStore = java.security.KeyStore.getInstance("PKCS12");
            keyStore.load(null, storePass);
            keyStore.setKeyEntry("client", privateKey, storePass,
                    new java.security.cert.Certificate[] { clientCert, caCert });
            var kmf = javax.net.ssl.KeyManagerFactory.getInstance(
                    javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, storePass);

            var sslCtx = javax.net.ssl.SSLContext.getInstance("TLSv1.3");
            sslCtx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);

            try (var rawSocket = new java.net.Socket()) {
                rawSocket.connect(new java.net.InetSocketAddress("127.0.0.1", port), 10000);
                rawSocket.setSoTimeout(10000);
                var in = rawSocket.getInputStream();
                var out = rawSocket.getOutputStream();

                // Read MariaDB initial server greeting packet
                byte[] header = in.readNBytes(4);
                if (header.length != 4) {
                    throw new AssertionError("Failed to read MariaDB greeting header");
                }
                int pktLen = (header[0] & 0xFF) | ((header[1] & 0xFF) << 8) | ((header[2] & 0xFF) << 16);
                int seq = header[3] & 0xFF;
                byte[] greeting = in.readNBytes(pktLen);
                if (greeting.length != pktLen) {
                    throw new AssertionError("Truncated MariaDB greeting packet");
                }

                // Send 36-byte MySQL/MariaDB SSLRequest packet (CLIENT_PROTOCOL_41 | CLIENT_SSL | CLIENT_SECURE_CONNECTION)
                int caps = 0x00008a00;
                byte[] sslReq = new byte[36];
                sslReq[0] = 32;
                sslReq[1] = 0;
                sslReq[2] = 0;
                sslReq[3] = (byte) (seq + 1);
                sslReq[4] = (byte) (caps & 0xFF);
                sslReq[5] = (byte) ((caps >> 8) & 0xFF);
                sslReq[6] = 0;
                sslReq[7] = 0;
                sslReq[8] = 0;
                sslReq[9] = 0;
                sslReq[10] = 0;
                sslReq[11] = 1; // max packet size 16 MiB
                sslReq[12] = 45; // utf8mb4_general_ci
                out.write(sslReq);
                out.flush();

                try (var sslSocket = (javax.net.ssl.SSLSocket) sslCtx.getSocketFactory()
                        .createSocket(rawSocket, "localhost", port, true)) {
                    sslSocket.setEnabledProtocols(new String[] { "TLSv1.3" });
                    var params = sslSocket.getSSLParameters();
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    sslSocket.setSSLParameters(params);
                    sslSocket.startHandshake();
                    String protocol = sslSocket.getSession().getProtocol();
                    if (!"TLSv1.3".equals(protocol)) {
                        throw new AssertionError("Expected Java mTLS TLSv1.3 handshake, got: " + protocol);
                    }
                }
            }
        }

        private static int runMysqlWithArgs(File mysqlExe, File binariesDir, int port, String user, char[] pw,
                String sql, String... extraArgs) throws Exception {
            Path cnf = SecurityUtils.createSecureTempFile("test_cli_", ".cnf");
            try {
                SecurityUtils.writeMyCnf(cnf, pw);
                java.util.List<String> cmd = new java.util.ArrayList<>();
                cmd.add(mysqlExe.getAbsolutePath());
                cmd.add("--defaults-file=" + cnf.toAbsolutePath());
                cmd.add("--protocol=tcp");
                cmd.add("-h");
                cmd.add("127.0.0.1");
                cmd.add("-P");
                cmd.add(String.valueOf(port));
                cmd.add("-u");
                cmd.add(user);
                java.util.Collections.addAll(cmd, extraArgs);
                cmd.add("-e");
                cmd.add(sql);
                ProcessBuilder pb = new ProcessBuilder(cmd);
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                Process p = pb.start();
                if (!p.waitFor(15, TimeUnit.SECONDS)) {
                    p.destroyForcibly();
                    return -1;
                }
                return p.exitValue();
            } finally {
                Files.deleteIfExists(cnf);
            }
        }

        private static String runMysqlCaptureWithArgs(File mysqlExe, File binariesDir, int port, String user, char[] pw,
                String sql, String... extraArgs) throws Exception {
            Path cnf = SecurityUtils.createSecureTempFile("test_cli_", ".cnf");
            try {
                SecurityUtils.writeMyCnf(cnf, pw);
                java.util.List<String> cmd = new java.util.ArrayList<>();
                cmd.add(mysqlExe.getAbsolutePath());
                cmd.add("--defaults-file=" + cnf.toAbsolutePath());
                cmd.add("--protocol=tcp");
                cmd.add("-h");
                cmd.add("127.0.0.1");
                cmd.add("-P");
                cmd.add(String.valueOf(port));
                cmd.add("-u");
                cmd.add(user);
                java.util.Collections.addAll(cmd, extraArgs);
                cmd.add("-e");
                cmd.add(sql);
                ProcessBuilder pb = new ProcessBuilder(cmd);
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                Process p = pb.start();
                byte[] out = p.getInputStream().readAllBytes();
                p.waitFor(15, TimeUnit.SECONDS);
                return new String(out, java.nio.charset.StandardCharsets.UTF_8);
            } finally {
                Files.deleteIfExists(cnf);
            }
        }

        private static int runMysql(File mysqlExe, File binariesDir, int port, String user, char[] pw, String sql)
                throws Exception {
            Path cnf = SecurityUtils.createSecureTempFile("test_cli_", ".cnf");
            try {
                SecurityUtils.writeMyCnf(cnf, pw);
                ProcessBuilder pb = new ProcessBuilder(
                        mysqlExe.getAbsolutePath(),
                        "--defaults-file=" + cnf.toAbsolutePath(),
                        "--protocol=tcp",
                        "-h", "127.0.0.1",
                        "-P", String.valueOf(port),
                        "-u", user,
                        "-e", sql);
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                Process p = pb.start();
                if (!p.waitFor(15, TimeUnit.SECONDS)) {
                    p.destroyForcibly();
                    return -1;
                }
                return p.exitValue();
            } finally {
                Files.deleteIfExists(cnf);
            }
        }

        private static String runMysqlCapture(File mysqlExe, File binariesDir, int port, String user, char[] pw,
                String sql) throws Exception {
            Path cnf = SecurityUtils.createSecureTempFile("test_cli_", ".cnf");
            try {
                SecurityUtils.writeMyCnf(cnf, pw);
                ProcessBuilder pb = new ProcessBuilder(
                        mysqlExe.getAbsolutePath(),
                        "--defaults-file=" + cnf.toAbsolutePath(),
                        "--protocol=tcp",
                        "-h", "127.0.0.1",
                        "-P", String.valueOf(port),
                        "-u", user,
                        "-e", sql);
                BinaryManager.configureLibraryEnvironment(pb.environment(), binariesDir);
                Process p = pb.start();
                byte[] out = p.getInputStream().readAllBytes();
                p.waitFor(15, TimeUnit.SECONDS);
                return new String(out, java.nio.charset.StandardCharsets.UTF_8);
            } finally {
                Files.deleteIfExists(cnf);
            }
        }
    }
}
