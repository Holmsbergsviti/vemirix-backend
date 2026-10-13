package com.acme.billing;

import java.nio.file.Files;
import java.nio.file.Paths;
import org.springframework.stereotype.Service;

@Service
public class StatementService {

    private static final String DIR = "/srv/statements";

    public byte[] loadStatement(long id) throws Exception {
        return Files.readAllBytes(Paths.get(DIR, id + ".pdf"));
    }
}
