package com.villagev.studio.dbc.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.io.InputStream;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.TimeUnit;
import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;
import com.villagev.studio.dbc.config.Manager;

public class RedisEngineTest {

    @Test
    void testEngineNormalizationAndConfigDefaults(@TempDir Path tempDir) throws Exception {
        assertEquals("mariadb", DatabaseConfig.normalizeEngine(null));
        assertEquals("mariadb", DatabaseConfig.normalizeEngine(""));
        assertEquals("mariadb", DatabaseConfig.normalizeEngine("mysql"));
        assertEquals("redis", DatabaseConfig.normalizeEngine("REDIS"));
        assertEquals("valkey", DatabaseConfig.normalizeEngine("Valkey"));
        assertThrows(IllegalArgumentException.class, () -> DatabaseConfig.normalizeEngine("sqlite"));

        DatabaseConfig r = new DatabaseConfig();
        r.setEngine("redis");
        assertEquals(6379, r.getPort());
        assertEquals("default", r.getUsername());
        assertTrue(r.isRedisFamily());
        assertEquals("Redis", r.displayEngine());

        String toml = """
                time-zone = "local"
                log-level = "warn"
                logs = false
                backup-type = "local"
                password = ""

                [database.legacy]
                ip = "127.0.0.1"

                [database.mysql_alias]
                engine = "mysql"

                [database.cache_alias]
                type = "redis"

                [database.vk]
                engine = "valkey"
                port = 6385
                username = "vk_user"
                """;
        Path cfgFile = tempDir.resolve("config.toml");
        Files.writeString(cfgFile, toml, StandardCharsets.UTF_8);

        tools.jackson.dataformat.toml.TomlMapper mapper = tools.jackson.dataformat.toml.TomlMapper.builder().build();
        AppConfig parsed = mapper.readValue(cfgFile.toFile(), AppConfig.class);
        assertEquals("mariadb", parsed.getDatabases().get("legacy").getEngine());
        assertEquals(3306, parsed.getDatabases().get("legacy").getPort());
        assertEquals("root", parsed.getDatabases().get("legacy").getUsername());
        assertEquals("mariadb", parsed.getDatabases().get("mysql_alias").getEngine());
        assertEquals("redis", parsed.getDatabases().get("cache_alias").getEngine());
        assertEquals(6379, parsed.getDatabases().get("cache_alias").getPort());
        assertEquals("default", parsed.getDatabases().get("cache_alias").getUsername());
        assertEquals("valkey", parsed.getDatabases().get("vk").getEngine());
        assertEquals(6385, parsed.getDatabases().get("vk").getPort());
        assertEquals("vk_user", parsed.getDatabases().get("vk").getUsername());

        String badToml = "[database.bad]\nengine = \"unknown_db\"\n";
        assertThrows(Exception.class, () -> mapper.readValue(badToml, AppConfig.class));

        String formatted = Manager.formatDatabaseToml("vk", parsed.getDatabases().get("vk"));
        assertTrue(formatted.contains("engine = \"valkey\""));
    }

    @Test
    void testWriteRedisConfHashesPasswordAndConfiguresTls(@TempDir Path tempDir) throws Exception {
        String secretPw = "My\"Weird\\Pass!2026";

        DatabaseConfig cfg = new DatabaseConfig();
        cfg.setEngine("redis");
        cfg.setIp("127.0.0.1");
        cfg.setPort(6399);
        cfg.setUsername("app_cache");
        cfg.setPassword(secretPw.toCharArray());
        cfg.setSsl(true);
        cfg.setTlsVersion("TLSv1.2,TLSv1.3");
        cfg.setRequireX509(true);

        TlsManager.TlsBundle bundle = new TlsManager.TlsBundle(
                tempDir.resolve("ca.pem"),
                tempDir.resolve("srv.pem"),
                tempDir.resolve("srv.key"),
                tempDir.resolve("cli.pem"),
                tempDir.resolve("cli.key"),
                "TLSv1.2,TLSv1.3",
                false);

        Path confPath = tempDir.resolve("redis.conf");
        RedisEngine.writeRedisConf(confPath, tempDir.resolve("data"), cfg, null, bundle, 6);

        String text = Files.readString(confPath, StandardCharsets.UTF_8);
        assertFalse(text.contains(secretPw), "Plaintext password must never appear in on-disk redis.conf");
        assertFalse(text.contains("app_cache"), "ACL username must not appear in on-disk redis.conf");
        assertFalse(text.contains("requirepass"), "requirepass must never appear in on-disk redis.conf");
        if (BinaryManager.isWindows()) {
            assertFalse(text.contains("user default off resetpass"));
        } else {
            assertTrue(text.contains("user default off resetpass"));
        }
        assertTrue(text.contains("port 0"));
        assertTrue(text.contains("tls-port 6399"));
        assertTrue(text.contains("tls-protocols \"TLSv1.2 TLSv1.3\""));
        assertTrue(text.contains("tls-auth-clients yes"));
        if (!BinaryManager.isWindows()) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(confPath)));
        }

        StringBuilder runtimeSb = new StringBuilder();
        RedisEngine.writeRuntimeRedisConf(runtimeSb, tempDir.resolve("data"), cfg, null, bundle, 6);
        String runtimeText = runtimeSb.toString();
        assertTrue(runtimeText.contains("user default off resetpass"));
        assertTrue(runtimeText.contains("user app_cache on resetpass \">My\\\"Weird\\\\Pass!2026\" ~* +@all"));

        Path v5Conf = tempDir.resolve("redis_v5.conf");
        RedisEngine.writeRedisConf(v5Conf, tempDir.resolve("data"), cfg, null, null, 5);
        String v5Disk = Files.readString(v5Conf, StandardCharsets.UTF_8);
        assertFalse(v5Disk.contains(secretPw));
        assertFalse(v5Disk.contains("requirepass"));
        StringBuilder v5Runtime = new StringBuilder();
        RedisEngine.writeRuntimeRedisConf(v5Runtime, tempDir.resolve("data"), cfg, null, null, 5);
        assertTrue(v5Runtime.toString().contains("requirepass \"My\\\"Weird\\\\Pass!2026\""));

        DatabaseConfig rootCfg = new DatabaseConfig();
        rootCfg.setEngine("redis");
        rootCfg.setPort(6400);
        rootCfg.setUsername("root");
        rootCfg.setPassword(secretPw.toCharArray());
        Path rootConf = tempDir.resolve("redis_root.conf");
        RedisEngine.writeRedisConf(rootConf, tempDir.resolve("data"), rootCfg, null, null, 6);
        String rootDisk = Files.readString(rootConf, StandardCharsets.UTF_8);
        assertFalse(rootDisk.contains(secretPw));
        if (BinaryManager.isWindows()) {
            assertFalse(rootDisk.contains("user default off resetpass"));
        } else {
            assertTrue(rootDisk.contains("user default off resetpass"));
        }
        StringBuilder rootRuntime = new StringBuilder();
        RedisEngine.writeRuntimeRedisConf(rootRuntime, tempDir.resolve("data"), rootCfg, null, null, 6);
        assertTrue(rootRuntime.toString().contains("user default off resetpass"));
        assertTrue(rootRuntime.toString().contains("user root on resetpass \">My\\\"Weird\\\\Pass!2026\" ~* +@all"));
    }

    @Test
    void testEngineMixDirectoryGuardAndLiveRedisE2E(@TempDir Path tempDir) throws Exception {
        Path testBins = tempDir.resolve("redis_binaries");
        boolean hasRedis = RedisEngine.ensureBinaries(testBins.toFile(), false, "redis");
        Assumptions.assumeTrue(hasRedis, "Redis/Valkey binary unavailable (offline or unsupported platform)");

        int freePort;
        try (ServerSocket ss = new ServerSocket(0)) {
            freePort = ss.getLocalPort();
        }

        String javaBin = Path.of(System.getProperty("java.home"), "bin",
                BinaryManager.isWindows() ? "java.exe" : "java").toString();
        String cp = System.getProperty("java.class.path");

        Path runnerLog = tempDir.resolve("e2e_runner.log");
        ProcessBuilder pb = new ProcessBuilder(
                javaBin,
                "-cp", cp,
                RedisE2ERunner.class.getName(),
                tempDir.toAbsolutePath().toString(),
                String.valueOf(freePort));
        pb.directory(tempDir.toFile());
        pb.redirectErrorStream(true);
        pb.redirectOutput(runnerLog.toFile());
        try {
            Process p = pb.start();
            try {
                p.getOutputStream().close();
            } catch (Exception ignored) {
            }
            boolean finished = p.waitFor(90, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                p.waitFor(5, TimeUnit.SECONDS);
                String logTxt = Files.exists(runnerLog) ? Files.readString(runnerLog, StandardCharsets.UTF_8) : "";
                fail("Redis E2E runner timed out:\n" + logTxt);
            }
            String logTxt = Files.exists(runnerLog) ? Files.readString(runnerLog, StandardCharsets.UTF_8) : "";
            assertEquals(0, p.exitValue(), "Redis E2E runner failed:\n" + logTxt);
        } finally {
            deleteDirectoryContentsWithRetry(tempDir);
        }
    }

    static void deleteDirectoryContentsWithRetry(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        for (int attempt = 0; attempt < 25; attempt++) {
            boolean failed = false;
            try (var stream = Files.walk(dir)) {
                List<Path> paths = stream.sorted(Comparator.reverseOrder()).toList();
                for (Path path : paths) {
                    if (path.equals(dir)) {
                        continue;
                    }
                    try {
                        Files.deleteIfExists(path);
                    } catch (IOException e) {
                        failed = true;
                    }
                }
            } catch (IOException e) {
                failed = true;
            }
            if (!failed) {
                return;
            }
            try {
                Thread.sleep(200);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    public static class RedisE2ERunner {
        private static int allocFreePort() throws Exception {
            try (ServerSocket ss = new ServerSocket(0)) {
                return ss.getLocalPort();
            }
        }

        public static void main(String[] args) throws Exception {
            Path workDir = Path.of(args[0]);
            int freePort = Integer.parseInt(args[1]);

            String pw1 = "Red\"is\\Pass!2026";
            String pw2 = "RotatedRedis#2027";
            AppConfig appCfg = new AppConfig();
            appCfg.setPassword("AesRedisBackup!2026".toCharArray());
            DatabaseConfig dbCfg = new DatabaseConfig();
            dbCfg.setEngine("redis");
            dbCfg.setIp("127.0.0.1");
            dbCfg.setPort(freePort);
            dbCfg.setUsername("app_cache");
            dbCfg.setPassword(pw1.toCharArray());
            appCfg.getDatabases().put("cache", dbCfg);

            DatabaseManager dm = new DatabaseManager(appCfg);
            try {
                // Engine-mix directory guards
                Files.createDirectories(workDir.resolve("databases/maria_data/mysql"));
                DatabaseConfig asRedis = new DatabaseConfig();
                asRedis.setEngine("redis");
                asRedis.setPort(allocFreePort());
                if (dm.startDatabase("maria_data", asRedis)) {
                    throw new AssertionError("Should refuse starting Redis over MariaDB mysql/ directory");
                }
                Files.createDirectories(workDir.resolve("databases/redis_data"));
                Files.write(workDir.resolve("databases/redis_data/dump.rdb"), "REDIS0009".getBytes(StandardCharsets.US_ASCII));
                DatabaseConfig asMaria = new DatabaseConfig();
                asMaria.setEngine("mariadb");
                asMaria.setPort(allocFreePort());
                if (dm.startDatabase("redis_data", asMaria)) {
                    throw new AssertionError("Should refuse starting MariaDB over Redis dump.rdb directory");
                }

                // Live Redis start
                if (!dm.startDatabase("cache", dbCfg)) {
                    throw new AssertionError("Failed to start live Redis instance");
                }

                // Unauthenticated PING -> -NOAUTH
                RedisEngine.RespReply noAuth = RedisEngine.sendCommand("", dbCfg, 3000, null, null, false, "PING");
                if (noAuth.type() != '-' || !noAuth.value().toUpperCase().contains("NOAUTH")) {
                    throw new AssertionError("Expected -NOAUTH, got: " + noAuth);
                }

                // Wrong password -> -WRONGPASS
                DatabaseConfig wrongCfg = dbCfg.copy();
                wrongCfg.setPassword("WrongPass!".toCharArray());
                boolean wrongRejected = false;
                try {
                    RedisEngine.sendCommand("", wrongCfg, 3000, null, null, true, "PING");
                } catch (Exception e) {
                    String upper = e.getMessage() != null ? e.getMessage().toUpperCase(java.util.Locale.ROOT) : "";
                    wrongRejected = upper.contains("WRONGPASS") || upper.contains("INVALID PASSWORD");
                }
                if (!wrongRejected) {
                    throw new AssertionError("Expected WRONGPASS error for bad password");
                }

                // Right auth SET/GET
                RedisEngine.RespReply setReply = RedisEngine.sendCommand("", dbCfg, 3000, null, null, true, "SET", "dbc_key", "hello_val");
                if (setReply.type() != '+' || !"OK".equals(setReply.value())) {
                    throw new AssertionError("SET failed: " + setReply);
                }
                RedisEngine.RespReply getReply = RedisEngine.sendCommand("", dbCfg, 3000, null, null, true, "GET", "dbc_key");
                if (getReply.type() != '$' || !"hello_val".equals(getReply.value())) {
                    throw new AssertionError("GET mismatch: " + getReply);
                }

                // Encrypted AES-256 ZIP backup containing .rdb starting with REDIS
                BackupManager bm = new BackupManager(dm);
                if (!bm.runBackup("cache", dbCfg, appCfg, true)) {
                    throw new AssertionError("Redis backup failed");
                }
                Path backupsDir = workDir.resolve("backups");
                List<Path> zips;
                try (var stream = Files.list(backupsDir)) {
                    zips = stream.filter(p -> p.getFileName().toString().endsWith(".zip")).toList();
                }
                if (zips.size() != 1) {
                    throw new AssertionError("Expected 1 backup zip, found: " + zips.size());
                }
                try (ZipFile zf = new ZipFile(zips.get(0).toFile(), appCfg.getPassword())) {
                    List<FileHeader> headers = zf.getFileHeaders();
                    if (headers.size() != 1 || !headers.get(0).getFileName().endsWith(".rdb")) {
                        throw new AssertionError("Expected single .rdb entry inside backup zip");
                    }
                    try (InputStream is = zf.getInputStream(headers.get(0))) {
                        byte[] header = is.readNBytes(5);
                        String magic = new String(header, StandardCharsets.US_ASCII);
                        if (!"REDIS".equals(magic)) {
                            throw new AssertionError("Backup RDB magic mismatch: " + magic);
                        }
                    }
                }

                // Stop, rotate password, restart, verify old rejected, new works, data persisted
                dm.stopDatabase("cache");
                if (dm.isRunning("cache")) {
                    throw new AssertionError("Redis should be stopped");
                }
                DatabaseConfig rotatedCfg = dbCfg.copy();
                rotatedCfg.setPassword(pw2.toCharArray());
                if (!dm.startDatabase("cache", rotatedCfg)) {
                    throw new AssertionError("Failed to restart Redis with rotated password");
                }
                boolean oldRejected = false;
                try {
                    RedisEngine.sendCommand("", dbCfg, 3000, null, null, true, "PING");
                } catch (Exception e) {
                    oldRejected = true;
                }
                if (!oldRejected) {
                    throw new AssertionError("Old password must be rejected after rotation");
                }
                RedisEngine.RespReply persisted = RedisEngine.sendCommand("", rotatedCfg, 3000, null, null, true, "GET", "dbc_key");
                if (persisted.type() != '$' || !"hello_val".equals(persisted.value())) {
                    throw new AssertionError("Data did not persist across restart: " + persisted);
                }
                dm.stopDatabase("cache");

                // Live TLS 1.3 + mTLS test when the resolved binary supports TLS
                if (!BinaryManager.isWindows()) {
                    java.io.File redisBinDir = workDir.resolve("redis_binaries").toFile();
                    java.io.File serverExe = RedisEngine.findServerExe(redisBinDir, "redis");
                    RedisEngine.ServerCapabilities caps = RedisEngine.detectServerCapabilities(serverExe, redisBinDir);
                    if (caps.supportsTls()) {
                        DatabaseConfig tlsCfg = new DatabaseConfig();
                        tlsCfg.setEngine("redis");
                        tlsCfg.setIp("127.0.0.1");
                        tlsCfg.setPort(freePort);
                        tlsCfg.setUsername("tls_cache");
                        tlsCfg.setPassword("RedisMtlsPass!2026".toCharArray());
                        tlsCfg.setSsl(true);
                        tlsCfg.setTlsVersion("TLSv1.3");
                        tlsCfg.setRequireX509(true);

                        if (!dm.startDatabase("cache_tls", tlsCfg)) {
                            throw new AssertionError("Failed to start TLS 1.3 + mTLS Redis instance");
                        }
                        TlsManager.TlsBundle tlsBundle = dm.getActiveTlsBundle("cache_tls");
                        if (tlsBundle == null) {
                            throw new AssertionError("Expected active TLS bundle for cache_tls");
                        }

                        // TLS without client cert must be rejected over TCP
                        TlsManager.TlsBundle noClientBundle = new TlsManager.TlsBundle(
                                tlsBundle.caPath(),
                                tlsBundle.serverCertPath(),
                                tlsBundle.serverKeyPath(),
                                null,
                                null,
                                "TLSv1.3",
                                false);
                        if (RedisEngine.ping("", tlsCfg, noClientBundle, null)) {
                            throw new AssertionError("Redis mTLS accepted TCP connection without client certificate");
                        }

                        // mTLS with client cert succeeds over TCP
                        RedisEngine.RespReply tlsSet = RedisEngine.sendCommand(
                                "", tlsCfg, 5000, tlsBundle, null, true, "SET", "tls_k", "tls_v");
                        if (tlsSet.type() != '+' || !"OK".equals(tlsSet.value())) {
                            throw new AssertionError("Redis mTLS SET failed: " + tlsSet);
                        }
                        RedisEngine.RespReply tlsGet = RedisEngine.sendCommand(
                                "", tlsCfg, 5000, tlsBundle, null, true, "GET", "tls_k");
                        if (tlsGet.type() != '$' || !"tls_v".equals(tlsGet.value())) {
                            throw new AssertionError("Redis mTLS GET failed: " + tlsGet);
                        }
                        if (!bm.runBackup("cache_tls", tlsCfg, appCfg, true)) {
                            throw new AssertionError("Redis mTLS backup failed");
                        }
                        dm.stopDatabase("cache_tls");
                        if (dm.isRunning("cache_tls")) {
                            throw new AssertionError("cache_tls should be stopped");
                        }
                    }
                }
            } finally {
                dm.stopAll();
            }
        }
    }
}
