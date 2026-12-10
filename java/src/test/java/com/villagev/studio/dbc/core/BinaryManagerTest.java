package com.villagev.studio.dbc.core;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import com.villagev.studio.dbc.config.AppConfig;
import com.villagev.studio.dbc.config.DatabaseConfig;
import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.ZipParameters;
import net.lingala.zip4j.model.enums.AesKeyStrength;
import net.lingala.zip4j.model.enums.EncryptionMethod;
import static org.junit.jupiter.api.Assertions.*;

public class BinaryManagerTest {

    @Test
    void testOsAndArchDetection() {
        String os = System.getProperty("os.name").toLowerCase();
        if (os.contains("win")) {
            assertTrue(BinaryManager.isWindows());
            assertFalse(BinaryManager.isLinux());
            assertFalse(BinaryManager.isMac());
        } else if (os.contains("mac")) {
            assertTrue(BinaryManager.isMac());
            assertFalse(BinaryManager.isWindows());
        } else if (os.contains("linux")) {
            assertTrue(BinaryManager.isLinux());
            assertFalse(BinaryManager.isWindows());
            assertFalse(BinaryManager.isMac());
        }

        String arch = System.getProperty("os.arch").toLowerCase();
        if (arch.matches("^(x86_64|amd64|x64)$")) {
            assertTrue(BinaryManager.isX86_64());
            assertFalse(BinaryManager.isArm64());
        } else if (arch.matches("^(aarch64|arm64|armv8.*)$")) {
            assertTrue(BinaryManager.isArm64());
            assertFalse(BinaryManager.isX86_64());
        }
    }

    @Test
    void testValidateBinariesWithEmptyDir(@TempDir Path tempDir) {
        File emptyDir = tempDir.toFile();
        assertFalse(BinaryManager.validateBinaries(emptyDir));
        assertFalse(BinaryManager.validateBinaries(null));
        assertFalse(BinaryManager.validateBinaries(new File(tempDir.toFile(), "non_existent")));
    }

    @Test
    void testDatabasesSafetyCheck(@TempDir Path tempDir) throws IOException {
        File databasesDir = tempDir.resolve("databases").toFile();
        databasesDir.mkdirs();
        File testDbFile = new File(databasesDir, "data.db");
        Files.writeString(testDbFile.toPath(), "vital user data");

        BinaryManager.cleanBinariesDir(databasesDir);

        assertTrue(testDbFile.exists(), "databases directory and its contents must NEVER be deleted!");
        assertEquals("vital user data", Files.readString(testDbFile.toPath()));
    }

    @Test
    void testCleanBinariesDirRemovesOnlyBinariesAndPreservesDatabases(@TempDir Path tempDir) throws IOException {
        File binariesDir = tempDir.resolve("mariaDB_binaries").toFile();
        File binDir = new File(binariesDir, "bin");
        binDir.mkdirs();
        File dummyBinary = new File(binDir, "dummy_broken_exe");
        Files.writeString(dummyBinary.toPath(), "broken");

        File accidentalDbDir = new File(binariesDir, "databases");
        accidentalDbDir.mkdirs();
        File vitalFile = new File(accidentalDbDir, "table.ibd");
        Files.writeString(vitalFile.toPath(), "keep_me");

        BinaryManager.cleanBinariesDir(binariesDir);

        assertTrue(binariesDir.exists());
        assertFalse(dummyBinary.exists());
        assertTrue(vitalFile.exists());
    }

    @Test
    void testEnsureExecutablePermissionsCreatesAliases(@TempDir Path tempDir) throws IOException {
        File binariesDir = tempDir.resolve("mariaDB_binaries").toFile();
        File binDir = new File(binariesDir, "bin");
        binDir.mkdirs();
        String ext = BinaryManager.isWindows() ? ".exe" : "";
        File mariadbDump = new File(binDir, "mariadb-dump" + ext);
        Files.writeString(mariadbDump.toPath(), "binary");

        BinaryManager.ensureExecutablePermissions(binariesDir);

        File mysqldumpAlias = new File(binDir, "mysqldump" + ext);
        assertTrue(mysqldumpAlias.exists(), "mysqldump alias should be created from mariadb-dump");
    }

    @Test
    void testCanExecuteInDirectory(@TempDir Path tempDir) {
        boolean canExec = BinaryManager.canExecuteInDirectory(tempDir.toFile());
        assertTrue(canExec);
    }

    @Test
    void testResolveBinariesDir(@TempDir Path tempDir) {
        File preferredDir = tempDir.resolve("mariaDB_binaries").toFile();
        File resolved = BinaryManager.resolveBinariesDir(preferredDir);
        assertNotNull(resolved);
        assertTrue(BinaryManager.canExecuteInDirectory(resolved));
    }

    @Test
    void testDatabaseConfigValidationAndConnectHost() {
        DatabaseConfig cfg = new DatabaseConfig();
        assertEquals(3306, cfg.getPort());
        cfg.setPort(-10);
        assertEquals(3306, cfg.getPort());
        cfg.setPort(3307);
        assertEquals(3307, cfg.getPort());
        cfg.setBackupInterval(0);
        assertEquals(1, cfg.getBackupInterval());

        assertEquals("127.0.0.1", DatabaseManager.resolveConnectHost("0.0.0.0"));
        assertEquals("127.0.0.1", DatabaseManager.resolveConnectHost("%"));
        assertEquals("127.0.0.1", DatabaseManager.resolveConnectHost("127.0.0.1"));
        assertEquals("192.168.1.25", DatabaseManager.resolveConnectHost("192.168.1.25"));

        AppConfig appCfg = new AppConfig();
        assertEquals("local", appCfg.getTimeZone());
        appCfg.setTimeZone(null);
        assertEquals("local", appCfg.getTimeZone());
    }

    @Test
    void testAes256EncryptionRoundTrip(@TempDir Path tempDir) throws Exception {
        File sqlFile = tempDir.resolve("test_dump.sql").toFile();
        String sqlContent = "CREATE TABLE `users` (`id` INT PRIMARY KEY, `name` VARCHAR(64));\nINSERT INTO `users` VALUES (1, 'Mykyta');\n";
        Files.writeString(sqlFile.toPath(), sqlContent);

        File zipFile = tempDir.resolve("test_dump.zip").toFile();
        char[] password = "super_secret_password_123".toCharArray();

        ZipParameters params = new ZipParameters();
        params.setEncryptFiles(true);
        params.setEncryptionMethod(EncryptionMethod.AES);
        params.setAesKeyStrength(AesKeyStrength.KEY_STRENGTH_256);

        try (ZipFile zf = new ZipFile(zipFile, password)) {
            zf.addFile(sqlFile, params);
        }

        File extractDir = tempDir.resolve("extracted").toFile();
        extractDir.mkdirs();
        try (ZipFile zf = new ZipFile(zipFile, password)) {
            assertTrue(zf.isEncrypted());
            zf.extractAll(extractDir.getAbsolutePath());
        }

        File extractedSql = new File(extractDir, "test_dump.sql");
        assertTrue(extractedSql.exists());
        assertEquals(sqlContent, Files.readString(extractedSql.toPath()));
    }
}
