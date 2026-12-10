<?php
/**
 * @link https://craftcms.com/
 * @copyright Copyright (c) Pixel & Tonic, Inc.
 * @license MIT
 */

namespace craft\sp;

use Craft;
use craft\controllers\AppController;
use craft\controllers\AssetsController;
use craft\helpers\UrlHelper;
use craft\models\UpdateRelease;
use craft\services\Api;
use craft\web\Application as WebApplication;
use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use Psr\Http\Message\RequestInterface;
use Throwable;
use yii\base\ActionEvent;
use yii\base\Application;
use yii\base\BootstrapInterface;
use yii\base\Controller;
use yii\base\Event;
use yii\web\BadRequestHttpException;
use yii\web\Response;
use craft\events\UpdateReleaseEvent;

/**
 * Security Patches Extension
 *
 * @author Pixel & Tonic, Inc. <support@pixelandtonic.com>
 */
class Extension implements BootstrapInterface
{
    private $handledVersions = [
        'craftcms/cms' => [
            '3.9.15',
            '4.14.15',
            '4.18.9',
            '5.6.17',
            '5.11.2',
        ],
    ];

    /**
     * @var array The advisories this extension mitigates, with the releases that fix them for each package. Craft
     * Console stops counting an advisory against an install once the install reports that it's mitigated.
     */
    private $mitigations = [
        // CVE-2024-56145
        'GHSA-2p6p-9rc9-62j9' => [
            'craftcms/cms' => ['3.9.14', '4.13.2', '5.5.2'],
        ],
        // CVE-2025-32432
        'GHSA-f3gw-9ww9-jmc3' => [
            'craftcms/cms' => ['3.9.15', '4.14.15', '5.6.17'],
        ],
        'GHSA-qcvp-ggx3-97r6' => [
            'craftcms/cms' => ['4.18.9', '5.11.2'],
        ],
    ];

    public function bootstrap($app)
    {
        $this->addApiHeaders($app);

        // CVE-2024-56145
        Event::on(Application::class, WebApplication::EVENT_INIT, function() {
            if (
                !Craft::$app->getRequest()->getIsConsoleRequest() &&
                !empty($_SERVER['argv'])
            ) {
                throw new BadRequestHttpException('argv not accepted on web requests.');
            }
        });

        // GHSA-qcvp-ggx3-97r6
        Event::on(Application::class, WebApplication::EVENT_INIT, function() {
            $request = Craft::$app->getRequest();
            if (
                !$request->getIsConsoleRequest() &&
                (
                    $this->containsSearchConfig($request->getQueryParams()) ||
                    $this->containsSearchConfig($request->getBodyParams())
                )
            ) {
                throw new BadRequestHttpException('Search query configs not accepted on web requests.');
            }
        });

        // GHSA-f3gw-9ww9-jmc3
        Event::on(AssetsController::class, Controller::EVENT_BEFORE_ACTION, function(ActionEvent $event) {
            if ($event->action->id === 'generate-transform') {
                $handle = Craft::$app->request->getBodyParam('handle');
                if ($handle && !is_string($handle)) {
                    throw new BadRequestHttpException('Invalid transform handle.');
                }
            }
        });

        if (
            class_exists(UpdateRelease::class) &&
            defined(sprintf('%s::EVENT_IS_CRITICAL', UpdateRelease::class))
        ) {
            Event::on(UpdateRelease::class, UpdateRelease::EVENT_IS_CRITICAL, function(UpdateReleaseEvent $event) {
                /** @var UpdateRelease $release */
                $release = $event->sender;
                if (
                    isset($this->handledVersions[$event->update->packageName]) &&
                    in_array($release->version, $this->handledVersions[$event->update->packageName])
                ) {
                    $event->handled = true;
                }
            });
        }
    }

    /**
     * Adds headers to the Craft API requests that Craft sends from PHP and from the control panel's JavaScript.
     *
     * @param Application $app
     */
    private function addApiHeaders($app)
    {
        // Requests from PHP go through the API service's Guzzle client
        if ($app->has('api', true)) {
            $this->addApiMiddleware(Craft::$app->getApi()->client);
        } else {
            // Wrap the service's definition, which a project can override, so requests that never call the API don't
            // create it
            $definition = $app->getComponents()['api'] ?? null;
            if ($definition !== null) {
                $app->set('api', function() use ($definition) {
                    /** @var Api $api */
                    $api = Craft::createObject($definition);
                    $this->addApiMiddleware($api->client);
                    return $api;
                });
            }
        }

        // Requests from JavaScript get their headers from the app/api-headers action
        Event::on(AppController::class, Controller::EVENT_AFTER_ACTION, function(ActionEvent $event) {
            if (
                $event->action->id === 'api-headers' &&
                $event->result instanceof Response &&
                is_array($event->result->data)
            ) {
                $event->result->data += $this->apiHeaders();
            }
        });
    }

    /**
     * @param Client|null $client
     */
    private function addApiMiddleware($client)
    {
        $handler = $client ? $client->getConfig('handler') : null;
        if (!$handler instanceof HandlerStack) {
            return;
        }

        $handler->push(Middleware::mapRequest(function(RequestInterface $request) {
            foreach ($this->apiHeaders() as $name => $value) {
                if (!$request->hasHeader($name)) {
                    $request = $request->withHeader($name, $value);
                }
            }
            return $request;
        }), 'security-patches');
    }

    /**
     * Returns the headers this extension adds to Craft API requests. Headers that Craft already sends keep Craft's
     * values.
     *
     * `X-Craft-Mitigations` lists the advisories this extension mitigates that affect the installed versions. The
     * others are the headers that Craft 4.18.10 and 5.12.6 started sending, so older installs send them too.
     *
     * @return string[]
     */
    private function apiHeaders(): array
    {
        $headers = [];

        try {
            if (!Craft::$app->getIsInstalled()) {
                return $headers;
            }

            $mitigations = $this->installMitigations();
            if (!empty($mitigations)) {
                $headers['X-Craft-Mitigations'] = implode(',', $mitigations);
            }

            if ($systemUid = Craft::$app->getSystemUid()) {
                $headers['X-Craft-System-Uid'] = $systemUid;
            }
            $primarySite = Craft::$app->getSites()->getPrimarySite();
            if ($primarySiteUrl = $this->absoluteUrl($primarySite->getBaseUrl())) {
                $headers['X-Craft-Primary-Site-Url'] = $primarySiteUrl;
            }
            // The control panel URL can contain the cpTrigger, so it's only sent over HTTPS
            if (
                stripos(Craft::$app->baseApiUrl, 'https://') === 0 &&
                ($cpUrl = $this->absoluteUrl(UrlHelper::removeParam(UrlHelper::cpUrl(), 'site')))
            ) {
                $headers['X-Craft-Cp-Url'] = $cpUrl;
            }
            $generalConfig = Craft::$app->getConfig()->getGeneral();
            $headers['X-Craft-Health'] = sprintf('devMode:%d,allowAdminChanges:%d', $generalConfig->devMode, $generalConfig->allowAdminChanges);
            // Web requests send the request's host, so console requests send the control panel's
            if (
                Craft::$app->getRequest()->getIsConsoleRequest() &&
                ($baseCpUrl = $this->absoluteUrl($generalConfig->baseCpUrl))
            ) {
                $headers['X-Craft-Host'] = strtolower(UrlHelper::hostInfo($baseCpUrl));
            }
        } catch (Throwable $e) {
            Craft::warning("Couldn’t get install info for the Craft API: {$e->getMessage()}", __METHOD__);
        }

        return $headers;
    }

    /**
     * Returns the IDs of the advisories this extension mitigates that affect the installed versions.
     *
     * @return string[]
     */
    private function installMitigations(): array
    {
        $installed = [];
        $ids = [];

        foreach ($this->mitigations as $id => $packages) {
            foreach ($packages as $package => $fixedVersions) {
                if (!array_key_exists($package, $installed)) {
                    $installed[$package] = $this->installedVersion($package);
                }
                if ($installed[$package] !== null && $this->isAffected($installed[$package], $fixedVersions)) {
                    $ids[] = $id;
                    break;
                }
            }
        }

        return $ids;
    }

    /**
     * Returns the installed version of Craft or a plugin, by its package name.
     *
     * @param string $package
     * @return string|null
     */
    private function installedVersion(string $package)
    {
        if ($package === 'craftcms/cms') {
            return Craft::$app->getVersion();
        }

        foreach (Craft::$app->getPlugins()->getAllPlugins() as $plugin) {
            if ($plugin->packageName === $package) {
                return $plugin->getVersion();
            }
        }

        return null;
    }

    /**
     * Returns whether a version comes before the release that fixes an advisory in its major version.
     *
     * @param string $version
     * @param string[] $fixedVersions
     * @return bool
     */
    private function isAffected(string $version, array $fixedVersions): bool
    {
        foreach ($fixedVersions as $fixedVersion) {
            if ((int)$fixedVersion === (int)$version && version_compare($version, $fixedVersion, '<')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns a URL if it's an absolute HTTP or HTTPS URL with no spaces or control characters.
     *
     * @param string|null $url
     * @return string|null
     */
    private function absoluteUrl($url)
    {
        if (!is_string($url) || !preg_match('/^https?:\/\/[\x21-\x7E]+$/i', $url)) {
            return null;
        }
        return $url;
    }

    /**
     * Returns whether the given request params contain a nested array with `query` and `attribute` keys,
     * which element queries would treat as a search query config.
     *
     * @param array $params
     * @return bool
     */
    private function containsSearchConfig(array $params): bool
    {
        foreach ($params as $value) {
            if (
                is_array($value) &&
                (isset($value['query'], $value['attribute']) || $this->containsSearchConfig($value))
            ) {
                return true;
            }
        }

        return false;
    }
}
