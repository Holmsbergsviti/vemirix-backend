package com.fleetyard.web;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.core.io.PathResource;
import org.springframework.core.io.Resource;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class PhotoController {

    private static final Path ROOT = Path.of("data/photos").toAbsolutePath();
    private static final Set<String> IMAGE_TYPES = Set.of("jpg", "jpeg", "png");

    @PostMapping("/api/vehicles/{id}/photos")
    public Map<String, String> upload(@PathVariable long id, @RequestParam("file") MultipartFile file) throws IOException {
        String ext = StringUtils.getFilenameExtension(file.getOriginalFilename());
        String name = id + "-" + UUID.randomUUID() + "." + ext;
        file.transferTo(ROOT.resolve(name));
        return Map.of("url", "/photos/" + name);
    }

    @PostMapping("/api/vehicles/{id}/manuals")
    public Map<String, String> manual(@PathVariable long id, @RequestParam("file") MultipartFile file) throws IOException {
        String original = file.getOriginalFilename();
        String ext = original.substring(original.lastIndexOf('.') + 1).toLowerCase();
        if (!IMAGE_TYPES.contains(ext) && !"pdf".equals(ext)) {
            throw new IllegalArgumentException("unsupported file type");
        }
        String name = id + "-" + UUID.randomUUID() + "." + ext;
        file.transferTo(ROOT.resolve(name));
        return Map.of("url", "/photos/" + name);
    }

    @GetMapping("/photos/{name}")
    public ResponseEntity<Resource> show(@PathVariable String name) throws IOException {
        Path file = ROOT.resolve(name).normalize();
        if (!file.startsWith(ROOT)) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_TYPE, Files.probeContentType(file))
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.inline().build().toString())
                .body(new PathResource(file));
    }
}
