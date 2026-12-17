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
        } else if ($request->getRequestTarget() === '/v1/token') {
            if (!$request->hasHeader('caas-key') or
                !$request->hasHeader('caas-credential')) {

                $log->info('Insufficient headers to authenticate.');
                return new EmptyResponse(400, ['caas-reason' => 'Insufficient Headers.']);
            }

            return $handler->handle($request);
        }

        $headers = ['caas-key', 'caas-credential', 'caas-qualifier'];

        if (!$request->hasHeader('caas-key') or
            !$request->hasHeader('caas-credential') or
            !$request->hasHeader('caas-qualifier')) {

            $log->info('Insufficient headers to authenticate or process.');
            return new EmptyResponse(400, ['caas-reason' => 'Insufficient Headers.']);
        }

        $offendingHeaders = [];
        $offense = false;

        foreach ($headers as $header) {
            $value = $request->getHeader($header);
            $value = $value[0];

            if(strlen($value) < 4) {
                $status = 411;
                $offendingHeaders[] = $header;
                $offense = true;
                break;
            } else if(strlen($value) >= 60) {
                $status = 431;
                $offendingHeaders[] = $header;
                $offense = true;
                break;
            }
        }

        if ($offense) {
            $log->info('Invalid headers to process.');
            return new EmptyResponse($status, ['caas-offending-headers' => implode(', ', $offendingHeaders)]);
        }

        return $handler->handle($request);
    }
}

