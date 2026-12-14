package org.example.sustcustodia.crypto;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;

public final class ForensicTimestamp {

    private static final DateTimeFormatter UTC_MILLIS =
        new DateTimeFormatterBuilder().appendInstant(3).toFormatter();

    private ForensicTimestamp() {
    }

    public static Instant truncateToMillis(Instant value) {
        return value.truncatedTo(ChronoUnit.MILLIS);
    }

    public static String formatUtcMillis(Instant value) {
        return UTC_MILLIS.format(truncateToMillis(value));
    }
}
