package ua.kpi.comsys.collections;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class LogAnalyzerTest {

    private LogAnalyzer analyzer;

    @BeforeEach
    void setUp() {
        analyzer = new LogAnalyzer();
    }

    @Test
    void getUniqueIps_ValidAndInvalidLines_ReturnsOnlyValidUniqueIps() {
        List<String> logs = Arrays.asList(
                "127.0.0.1 ident alice [01/May/2025:07:20:10 +0000] \"GET /index.html HTTP/1.1\" 200 9481",
                "192.168.1.10 - - [01/May/2025:07:21:15 +0000] \"POST /api/login HTTP/1.1\" 401 128",
                "127.0.0.1 ident alice [01/May/2025:07:22:00 +0000] \"GET /about.html HTTP/1.1\" 200 1024",
                "invalid log line without structure",
                "999.999.1.1 - - [01/May/2025:07:23:00 +0000] \"GET / HTTP/1.1\" 200 100",
                "",
                null
        );

        Set<String> result = analyzer.getUniqueIps(logs);

        assertEquals(Set.of("127.0.0.1", "192.168.1.10"), result);
    }

    @Test
    void getUniqueIps_EmptyList_ReturnsEmptySet() {
        Set<String> result = analyzer.getUniqueIps(Collections.emptyList());
        assertTrue(result.isEmpty());
    }

    @Test
    void getUniqueIps_NullList_ThrowsIllegalArgumentException() {
        IllegalArgumentException ex = assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.getUniqueIps(null)
        );
        assertEquals("logLines cannot be null", ex.getMessage());
    }

    @Test
    void getTopIps_FrequencyAndLexicographicalTieBreaking_ReturnsSortedTopIps() {
        List<String> logs = List.of(
                "10.0.0.2 - - [01/May/2025:08:00:01 +0000] \"GET /a HTTP/1.1\" 200 100",
                "10.0.0.2 - - [01/May/2025:08:00:02 +0000] \"GET /b HTTP/1.1\" 200 100",
                "10.0.0.1 - - [01/May/2025:08:00:03 +0000] \"GET /c HTTP/1.1\" 200 100",
                "10.0.0.1 - - [01/May/2025:08:00:04 +0000] \"GET /d HTTP/1.1\" 200 100",
                "192.168.0.1 - - [01/May/2025:08:00:05 +0000] \"GET /e HTTP/1.1\" 200 100",
                "192.168.0.1 - - [01/May/2025:08:00:06 +0000] \"GET /f HTTP/1.1\" 200 100",
                "192.168.0.1 - - [01/May/2025:08:00:07 +0000] \"GET /g HTTP/1.1\" 200 100",
                "172.16.0.1 - - [01/May/2025:08:00:08 +0000] \"GET /h HTTP/1.1\" 200 100"
        );

        // Частоти: 192.168.0.1 (3), 10.0.0.1 (2), 10.0.0.2 (2), 172.16.0.1 (1)
        // При нічиїй (2 рази) "10.0.0.1" йде перед "10.0.0.2" лексикографічно
        List<String> top3 = analyzer.getTopIps(logs, 3);

        assertEquals(List.of("192.168.0.1", "10.0.0.1", "10.0.0.2"), top3);
    }

    @Test
    void getTopIps_TopNGreaterThanUniqueCount_ReturnsAllAvailableSorted() {
        List<String> logs = List.of(
                "10.0.0.5 - - [01/May/2025:08:00:01 +0000] \"GET / HTTP/1.1\" 200 100",
                "10.0.0.1 - - [01/May/2025:08:00:02 +0000] \"GET / HTTP/1.1\" 200 100"
        );

        List<String> result = analyzer.getTopIps(logs, 10);

        assertEquals(List.of("10.0.0.1", "10.0.0.5"), result);
    }

    @Test
    void getTopIps_NullList_ThrowsIllegalArgumentException() {
        IllegalArgumentException ex = assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.getTopIps(null, 3)
        );
        assertEquals("logLines cannot be null", ex.getMessage());
    }

    @Test
    void getTopIps_NonPositiveTopN_ThrowsIllegalArgumentException() {
        List<String> logs = Collections.emptyList();

        IllegalArgumentException exZero = assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.getTopIps(logs, 0)
        );
        assertEquals("topN must be greater than 0", exZero.getMessage());

        IllegalArgumentException exNegative = assertThrows(
                IllegalArgumentException.class,
                () -> analyzer.getTopIps(logs, -5)
        );
        assertEquals("topN must be greater than 0", exNegative.getMessage());
    }
}