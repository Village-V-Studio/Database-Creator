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
    }

    @Test
    void testWriteMyCnfAndSqlEscapingPreventInjection(@TempDir Path tempDir) throws Exception {
        Path cnf = tempDir.resolve("test.cnf");
        char[] pw = "a\"b\\c\nd\re".toCharArray();
        SecurityUtils.writeMyCnf(cnf, pw);
        String content = Files.readString(cnf);
        assertEquals("[client]\npassword=\"a\\\"b\\\\c\\nd\\re\"\n", content);
        assertEquals(2, content.split("\n").length);

        StringBuilder sql = new StringBuilder();
        SecurityUtils.appendSqlEscaped(sql, "x'y\\z\n1\r2\0".toCharArray());
        assertEquals("x''y\\\\z\\n1\\r2\\0", sql.toString());

        StringBuilder bootstrapSql = new StringBuilder();
        DatabaseManager.writeBootstrapSql(bootstrapSql, "mydb", "app_u", "Sec'ret\\1".toCharArray(), "127.0.0.1");
        String bootstrapText = bootstrapSql.toString();
        assertTrue(bootstrapText.startsWith("FLUSH PRIVILEGES;\n"));
        assertTrue(bootstrapText.contains("IDENTIFIED BY 'Sec''ret\\\\1';\n"));
        assertFalse(bootstrapText.contains("IDENTIFIED VIA mysql_native_password"));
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
                        || Files.exists(crashDir.resolve("mysql").resolve("broken_partial.txt"))) {
                    throw new AssertionError("Crash recovery marker or partial file remained after recovery");
                }
            } finally {
                dbManager.stopAll();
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
