<?php
require_once __DIR__ . '/../lib/view.php';
require_once __DIR__ . '/../lib/uploads.php';

$page = $_GET['page'] ?? 'home';
render_page($page);

if (isset($_FILES['avatar'])) {
    store_avatar($_FILES['avatar']['tmp_name']);
}
