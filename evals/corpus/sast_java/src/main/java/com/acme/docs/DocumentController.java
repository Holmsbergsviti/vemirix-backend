package com.acme.docs;

import java.io.File;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DocumentController {

    private static final String UPLOAD_DIR = "/srv/uploads";
    private static final String TABLE = "documents";
    private final Connection db;

    public DocumentController(Connection db) {
        this.db = db;
    }

    @GetMapping("/search")
    public ResultSet search(@RequestParam("q") String term) throws Exception {
        Statement st = db.createStatement();
        return st.executeQuery("SELECT id, title FROM " + TABLE + " WHERE title = '" + term + "'");
    }

    @GetMapping("/by-owner")
    public ResultSet byOwner(@RequestParam("owner") long owner) throws Exception {
        PreparedStatement ps = db.prepareStatement("SELECT id, title FROM " + TABLE + " WHERE owner_id = ?");
        ps.setLong(1, owner);
        return ps.executeQuery();
    }

    @GetMapping("/download")
    public byte[] download(@RequestParam String name) throws IOException {
        return Files.readAllBytes(Paths.get(UPLOAD_DIR, name));
    }

    @GetMapping("/thumbnail")
    public byte[] thumbnail(@RequestParam String name) throws IOException {
        Path safe = Paths.get(name).getFileName();
        return Files.readAllBytes(Paths.get(UPLOAD_DIR, "thumbs").resolve(safe));
    }

    @PostMapping("/convert")
    public void convert(HttpServletRequest request) throws IOException {
        String format = request.getParameter("format");
        Runtime.getRuntime().exec("sh -c 'pandoc -t " + format + " /srv/in.md'");
    }

    @PostMapping("/version")
    public void version() throws IOException {
        new ProcessBuilder("git", "rev-parse", "HEAD").start();
    }

    @PostMapping("/import")
    public Object importLegacy(HttpServletRequest request) throws Exception {
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        return in.readObject();
    }

    @GetMapping("/preview")
    public Object preview(@RequestParam String url) throws IOException {
        return new URL(url).openStream().readAllBytes();
    }

    @GetMapping("/login")
    public void login(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getParameter("next"));
    }

    @GetMapping("/hello")
    public void hello(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().write("<h1>Hello " + request.getParameter("name") + "</h1>");
    }
}
