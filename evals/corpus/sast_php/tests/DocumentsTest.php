<?php

final class DocumentsTest extends TestCase
{
    protected function tearDown(): void
    {
        $tmp = sys_get_temp_dir();
        shell_exec("rm -rf $tmp/docs-*");
    }
}
