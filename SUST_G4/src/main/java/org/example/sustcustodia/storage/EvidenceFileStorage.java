package org.example.sustcustodia.storage;

import java.io.IOException;
import java.io.InputStream;

public interface EvidenceFileStorage {

    StoredEvidenceFile store(String storageKey, InputStream content);

    InputStream open(String storageKey) throws IOException;

    FileDigest digest(String storageKey) throws IOException;

    void delete(String storageKey) throws IOException;
}
