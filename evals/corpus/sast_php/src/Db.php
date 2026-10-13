<?php

final class Db
{
    public static function connect(): PDO
    {
        return new PDO(getenv('DATABASE_DSN'), getenv('DATABASE_USER'), getenv('DATABASE_PASSWORD'));
    }
}
