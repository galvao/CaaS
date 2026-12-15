<?php

declare(strict_types = 1);

namespace App\Service;

class ZuptDetector
{
    public function __invoke(): bool
    {
        if (
            (is_file('/usr/lib64/libzupt.so') or is_file('/usr/lib/php/extensions/no-debug-non-zts-20240924/libzupt.so'))
            and extension_loaded('ffi')) {

            try {
                $zupt = new \Zupt\Zupt();
            } catch (\Throwable $t) {
                return false;
            }

            return true;
        }

        return false;
    }
}
