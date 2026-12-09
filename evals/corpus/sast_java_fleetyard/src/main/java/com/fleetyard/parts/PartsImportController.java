package com.fleetyard.parts;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import javax.xml.parsers.DocumentBuilderFactory;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

@RestController
public class PartsImportController {

    @PostMapping("/api/parts/import")
    public Map<String, Object> importParts(@RequestParam("file") MultipartFile file) throws Exception {
        Document doc;
        try (InputStream in = file.getInputStream()) {
            doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
        }
        NodeList names = doc.getElementsByTagName("part");
        List<String> added = new ArrayList<>();
        for (int i = 0; i < names.getLength(); i++) {
            added.add(names.item(i).getTextContent().trim());
        }
        return Map.of("added", added);
    }
}
