package com.villagev.studio.dbc.core;

import static org.junit.jupiter.api.Assertions.*;

import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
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

public class PostgresEngineTest {

    @Test
    void testNormalizationDefaultsAndHbaTranslation(@TempDir Path tempDir) throws Exception {
        assertEquals("postgresql", DatabaseConfig.normalizeEngine("postgresql"));
        assertEquals("postgresql", DatabaseConfig.normalizeEngine("postgres"));
        assertEquals("postgresql", DatabaseConfig.normalizeEngine("PGSQL"));

        DatabaseConfig pg = new DatabaseConfig();
        pg.setEngine("postgres");
        assertEquals(5432, pg.getPort());
        assertEquals("postgres", pg.getUsername());
        assertTrue(pg.isPostgres());
        assertFalse(pg.isMariaDb());
        assertFalse(pg.isRedisFamily());
        assertEquals("PostgreSQL", pg.displayEngine());

        String toml = """
                [database.pg_alias]
                engine = "postgres"

                [database.pgsql_alias]
                type = "pgsql"
                """;
        Path cfgFile = tempDir.resolve("config.toml");
        Files.writeString(cfgFile, toml, StandardCharsets.UTF_8);
        tools.jackson.dataformat.toml.TomlMapper mapper = tools.jackson.dataformat.toml.TomlMapper.builder().build();
        AppConfig parsed = mapper.readValue(cfgFile.toFile(), AppConfig.class);
        assertEquals("postgresql", parsed.getDatabases().get("pg_alias").getEngine());
        assertEquals(5432, parsed.getDatabases().get("pg_alias").getPort());
        assertEquals("postgres", parsed.getDatabases().get("pg_alias").getUsername());
        assertEquals("postgresql", parsed.getDatabases().get("pgsql_alias").getEngine());

        assertTrue(Manager.formatDatabaseToml("pg_alias", parsed.getDatabases().get("pg_alias"))
                .contains("engine = \"postgresql\""));

        assertEquals(List.of("0.0.0.0/0", "::/0"), PostgresEngine.translatePgHbaHostEntries("%"));
        assertEquals(List.of("192.168.1.0/24"), PostgresEngine.translatePgHbaHostEntries("192.168.1.%"));
        assertEquals(List.of("10.0.0.5/32"), PostgresEngine.translatePgHbaHostEntries("10.0.0.5"));
        assertEquals(List.of("2001:db8::1/128"), PostgresEngine.translatePgHbaHostEntries("2001:db8::1"));
        assertEquals(List.of("10.20.0.0/16"), PostgresEngine.translatePgHbaHostEntries("10.20.0.0/16"));

        DatabaseConfig cfg = new DatabaseConfig();
        cfg.setEngine("postgresql");
        cfg.setIp("0.0.0.0");
        cfg.setPort(5439);
        cfg.setUsername("app_pg");
        cfg.setPassword("SuperSecretPgPassword!99".toCharArray());
        cfg.setAllowedHosts("10.0.0.5,192.168.1.%");
        cfg.setSsl(true);
        cfg.setTlsVersion("TLSv1.3");
        cfg.setRequireSecureTransport(true);
        cfg.setRequireX509(true);

        TlsManager.TlsBundle bundle = new TlsManager.TlsBundle(
                tempDir.resolve("ca.pem"),
                tempDir.resolve("srv.pem"),
                tempDir.resolve("srv.key"),
                tempDir.resolve("cli.pem"),
                tempDir.resolve("cli.key"),
                "TLSv1.3",
                false);

        Path pgConf = tempDir.resolve("postgresql.conf");
        Path hbaConf = tempDir.resolve("pg_hba.conf");
        PostgresEngine.writePostgresqlConf(pgConf, cfg, tempDir.resolve("run"), bundle);
        PostgresEngine.writePgHbaConf(hbaConf, cfg, true);
        String confTxt = Files.readString(pgConf, StandardCharsets.UTF_8);
        String hbaTxt = Files.readString(hbaConf, StandardCharsets.UTF_8);
        assertFalse(confTxt.contains("SuperSecretPgPassword!99"));
        assertFalse(hbaTxt.contains("SuperSecretPgPassword!99"));
        assertTrue(confTxt.contains("listen_addresses = '*'"));
        assertTrue(confTxt.contains("ssl = on"));
        assertTrue(confTxt.contains("ssl_min_protocol_version = 'TLSv1.3'"));
        assertTrue(hbaTxt.contains("hostnossl all all 0.0.0.0/0 reject"));
        assertTrue(hbaTxt.contains("hostssl all all 10.0.0.5/32 scram-sha-256 clientcert=verify-ca"));
        assertTrue(hbaTxt.contains("hostssl all all 192.168.1.0/24 scram-sha-256 clientcert=verify-ca"));
        if (!BinaryManager.isWindows()) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(pgConf)));
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(hbaConf)));
        }

        DatabaseConfig lanCfg = cfg.copy();
        lanCfg.setIp("192.168.1.50");
        Path lanHba = tempDir.resolve("pg_hba_lan.conf");
        PostgresEngine.writePgHbaConf(lanHba, lanCfg, true);
        String lanHbaTxt = Files.readString(lanHba, StandardCharsets.UTF_8);
        assertTrue(lanHbaTxt.contains(
                "hostssl replication postgres 192.168.1.50/32 scram-sha-256 clientcert=verify-ca"));
    }

    @Test
    void testEngineMixGuardsAndLivePostgresE2E(@TempDir Path tempDir) throws Exception {
        Path testBins = tempDir.resolve("postgres_binaries");
        boolean hasPg = PostgresEngine.ensureBinaries(testBins.toFile());
        Assumptions.assumeTrue(hasPg, "PostgreSQL binary unavailable (offline or unsupported platform)");

        int freePort;
        try (ServerSocket ss = new ServerSocket(0)) {
            freePort = ss.getLocalPort();
        }

        String javaBin = Path.of(System.getProperty("java.home"), "bin",
                BinaryManager.isWindows() ? "java.exe" : "java").toString();
        String cp = System.getProperty("java.class.path");

        Path runnerLog = tempDir.resolve("e2e_runner.log");
        ProcessBuilder pb = new ProcessBuilder(
                javaBin, "-cp", cp,
                PostgresE2ERunner.class.getName(),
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
            boolean finished = p.waitFor(120, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                p.waitFor(5, TimeUnit.SECONDS);
                String logTxt = Files.exists(runnerLog) ? Files.readString(runnerLog, StandardCharsets.UTF_8) : "";
                fail("PostgreSQL E2E runner timed out:\n" + logTxt);
            }
            String logTxt = Files.exists(runnerLog) ? Files.readString(runnerLog, StandardCharsets.UTF_8) : "";
            assertEquals(0, p.exitValue(), "PostgreSQL E2E runner failed:\n" + logTxt);
        } finally {
            RedisEngineTest.deleteDirectoryContentsWithRetry(tempDir);
        }
    }

    public static class PostgresE2ERunner {
        private static int allocFreePort() throws Exception {
            try (ServerSocket ss = new ServerSocket(0)) {
                return ss.getLocalPort();
            }
        }

        public static void main(String[] args) throws Exception {
            Path workDir = Path.of(args[0]);
            int freePort = Integer.parseInt(args[1]);

            AppConfig appCfg = new AppConfig();
            appCfg.setPassword("AesPgBackup!2026".toCharArray());
            DatabaseConfig pgCfg = new DatabaseConfig();
            pgCfg.setEngine("postgresql");
            pgCfg.setIp("127.0.0.1");
            pgCfg.setPort(freePort);
            pgCfg.setUsername("app_u1");
            pgCfg.setPassword("Pg\"Sec\\Pass!2026'Привіт".toCharArray());
            pgCfg.setSsl(true);
            pgCfg.setTlsVersion("TLSv1.3");
            pgCfg.setRequireX509(true);
            appCfg.getDatabases().put("shop_pg", pgCfg);

            DatabaseManager dm = new DatabaseManager(appCfg);
            try {
                DatabaseConfig badPg = pgCfg.copy();
                badPg.setUsername("pg_reserved");
                if (dm.startDatabase("shop_pg_bad", badPg)) {
                    throw new AssertionError("Should reject reserved PostgreSQL role prefix 'pg_'");
                }
                // 3-way engine mix directory guards
                Files.createDirectories(workDir.resolve("databases/pg_dir"));
                Files.writeString(workDir.resolve("databases/pg_dir/PG_VERSION"), "17\n", StandardCharsets.UTF_8);
                DatabaseConfig asMaria = new DatabaseConfig();
                asMaria.setEngine("mariadb");
                asMaria.setPort(allocFreePort());
                if (dm.startDatabase("pg_dir", asMaria)) {
                    throw new AssertionError("Should refuse starting MariaDB over PostgreSQL directory");
                }
                DatabaseConfig asRedis = new DatabaseConfig();
                asRedis.setEngine("redis");
                asRedis.setPort(allocFreePort());
                if (dm.startDatabase("pg_dir", asRedis)) {
                    throw new AssertionError("Should refuse starting Redis over PostgreSQL directory");
                }
                Files.createDirectories(workDir.resolve("databases/maria_dir/mysql"));
                DatabaseConfig asPg = new DatabaseConfig();
                asPg.setEngine("postgresql");
                asPg.setPort(allocFreePort());
                if (dm.startDatabase("maria_dir", asPg)) {
                    throw new AssertionError("Should refuse starting PostgreSQL over MariaDB directory");
                }

                // Live PostgreSQL TLS 1.3 + mTLS start + ping + backup
                if (!dm.startDatabase("shop_pg", pgCfg)) {
                    throw new AssertionError("Failed to start live PostgreSQL instance");
                }
                if (!PostgresEngine.ping("shop_pg", pgCfg, dm.getActiveTlsBundle("shop_pg"), dm.getActiveCaPath("shop_pg"))) {
                    throw new AssertionError("PostgreSQL ping failed");
                }
                BackupManager bm = new BackupManager(dm);
                if (!bm.runBackup("shop_pg", pgCfg, appCfg, true)) {
                    throw new AssertionError("PostgreSQL backup failed");
                }
                try (var stream = Files.list(workDir.resolve("backups"))) {
                    Path zipPath = stream.filter(f -> f.toString().endsWith(".zip")).findFirst().orElseThrow();
                    try (ZipFile zf = new ZipFile(zipPath.toFile(), appCfg.getPassword())) {
                        List<FileHeader> headers = zf.getFileHeaders();
                        if (headers.isEmpty() || !headers.get(0).isEncrypted()) {
                            throw new AssertionError("Expected encrypted PostgreSQL backup zip");
                        }
                    }
                }
                dm.stopDatabase("shop_pg");
                if (dm.isRunning("shop_pg")) {
                    throw new AssertionError("PostgreSQL failed to stop");
                }
            } finally {
                dm.stopAll();
            }
        }
    }
}
