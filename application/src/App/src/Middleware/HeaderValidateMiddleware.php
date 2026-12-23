<?php
declare(strict_types = 1);

namespace App\Middleware;

use \DateTimeImmutable;

use Laminas\{
    Db\Adapter\Adapter,
    Db\Sql\Predicate\Predicate,
    Diactoros\Response\EmptyResponse,
};

use LaminasDbCompanion\DataGateway;

use Psr\Http\{
    Message\ResponseInterface,
    Message\ServerRequestInterface,
    Server\MiddlewareInterface,
    Server\RequestHandlerInterface,
};

use App\Service\LogService as Log;

class HeaderValidateMiddleware implements MiddlewareInterface
{
    private $dbAdapter;

    public function __construct($db)
    {
        $this->dbAdapter = $db;
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $log = Log::getLog();

        if ($request->getRequestTarget() === '/v1/signup') {
            return $handler->handle($request);
        }

        $requiredHeaders = ['caas-key', 'caas-credential'];
        $offendingHeaders = [];

        if ($request->getRequestTarget() !== '/v1/token') {
            $requiredHeaders[] = 'caas-qualifier';
        }

        foreach ($requiredHeaders as $header => $value) {
            if (!$request->hasHeader($header) or trim($value) === '') {
                $status = 400;
                $offendingHeaders[] = $header;

                break;
            } else if (strlen(trim($vaklue)) < 4) {
                $status = 411;
                $offendingHeaders[] = $header;

                break;
            } else if (strlen(trim($vaklue)) > 60) {
                $status = 431;
                $offendingHeaders[] = $header;

                break;
            }
        }

        if (count($offendingHeaders) > 0) {
            $msg = 'Insufficient headers to process the request.';
            $log->info($msg . ': ' . implode(', ', $offendingHeaders));

            return new EmptyResponse($status, [
                'caas-reason' => $msg,
                'caas-offending-headers' => $offendingHeaders,
            ]);
        }

        return $handler->handle($request);
    }
}
