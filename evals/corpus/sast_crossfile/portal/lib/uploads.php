<?php

const AVATAR_DIR = '/srv/avatars';

function store_avatar($tmp)
{
    $bytes = file_get_contents($tmp);
    file_put_contents(AVATAR_DIR . '/' . sha1($bytes) . '.png', $bytes);
}
