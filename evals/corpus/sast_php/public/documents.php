<?php
require __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/../src/Db.php';

const UPLOAD_DIR = '/srv/uploads';

$pdo = Db::connect();
$action = $_GET['action'] ?? 'list';

if ($action === 'search') {
    $term = $_GET['q'];
    $rows = $pdo->query("SELECT id, title FROM documents WHERE title LIKE '%$term%'")->fetchAll();
    echo json_encode($rows);
}

if ($action === 'by-owner') {
    $stmt = $pdo->prepare('SELECT id, title FROM documents WHERE owner_id = ?');
    $stmt->execute([$_GET['owner']]);
    echo json_encode($stmt->fetchAll());
}

if ($action === 'page') {
    $page = (int) $_GET['page'];
    $rows = $pdo->query('SELECT id FROM documents LIMIT 50 OFFSET ' . ($page * 50))->fetchAll();
    echo json_encode($rows);
}

if ($action === 'convert') {
    $format = $_POST['format'];
    shell_exec("pandoc -t $format " . UPLOAD_DIR . "/in.md");
}

if ($action === 'thumbnail') {
    $name = $_POST['name'];
    exec('convert ' . escapeshellarg(UPLOAD_DIR . '/' . basename($name)) . ' -resize 200x200 /tmp/t.png');
}

if ($action === 'download') {
    readfile(UPLOAD_DIR . '/' . $_GET['name']);
}

if ($action === 'preview') {
    $url = $_GET['url'];
    echo htmlspecialchars(file_get_contents($url), ENT_QUOTES, 'UTF-8');
}

if ($action === 'page-view') {
    include __DIR__ . '/../templates/' . $_GET['view'] . '.php';
}

if ($action === 'restore') {
    $state = unserialize(base64_decode($_COOKIE['state']));
}

if ($action === 'hello') {
    echo "<h1>Hello " . $_GET['name'] . "</h1>";
}

if ($action === 'greet') {
    echo "<h1>Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . "</h1>";
}

if ($action === 'login') {
    header('Location: ' . $_GET['next']);
    exit;
}
