package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
)

type Settings struct {
	AcceptCanaryUpdates                         *bool          `json:"acceptCanaryUpdates,omitempty"`
	ActiveOrganizationName                      *string        `json:"activeOrganizationName,omitempty"`
	AllowBetaFeatures                           *bool          `json:"allowBetaFeatures,omitempty"`
	AnalyticsEnabled                            *bool          `json:"analyticsEnabled,omitempty"`
	AutoDownloadUpdates                         *bool          `json:"autoDownloadUpdates,omitempty"`
	AutoPauseTimedActivitySeconds               *int           `json:"autoPauseTimedActivitySeconds,omitempty"`
	AutoPauseTimeoutSeconds                     *int           `json:"autoPauseTimeoutSeconds,omitempty"`
	AutoStart                                   *bool          `json:"autoStart,omitempty"`
	AutoStartError                              *string        `json:"autoStartError,omitempty"`
	BackupData                                  *bool          `json:"backupData,omitempty"`
	BlockDockerLoad                             *bool          `json:"blockDockerLoad,omitempty"`
	CloudIdleTimeoutSeconds                     *int           `json:"cloudIdleTimeoutSeconds,omitempty"`
	ContainerTerminal                           *string        `json:"containerTerminal,omitempty"`
	ContainersOverrideProxyEmbeddedPAC          *string        `json:"containersOverrideProxyEmbeddedPAC,omitempty"`
	ContainersOverrideProxyExclude              *string        `json:"containersOverrideProxyExclude,omitempty"`
	ContainersOverrideProxyHttp                 *string        `json:"containersOverrideProxyHttp,omitempty"`
	ContainersOverrideProxyHttps                *string        `json:"containersOverrideProxyHttps,omitempty"`
	ContainersOverrideProxyPAC                  *string        `json:"containersOverrideProxyPAC,omitempty"`
	ContainersOverrideProxyTCP                  *string        `json:"containersOverrideProxyTCP,omitempty"`
	ContainersOverrideProxyTransparentPorts     *string        `json:"containersOverrideProxyTransparentPorts,omitempty"`
	ContainersProxyHttpMode                     *string        `json:"containersProxyHttpMode,omitempty"`
	Cpus                                        *int           `json:"cpus,omitempty"`
	CredentialHelper                            *string        `json:"credentialHelper,omitempty"`
	CustomWslDistroDir                          *string        `json:"customWslDistroDir,omitempty"`
	DataFolder                                  *string        `json:"dataFolder,omitempty"`
	DefaultNetworkingMode                       *string        `json:"defaultNetworkingMode,omitempty"`
	DefaultSnapshotter                          *string        `json:"defaultSnapshotter,omitempty"`
	DeprecatedCgroupv1                          *bool          `json:"deprecatedCgroupv1,omitempty"`
	DesktopTerminalEnabled                      *bool          `json:"desktopTerminalEnabled,omitempty"`
	DisableHardwareAcceleration                 *bool          `json:"disableHardwareAcceleration,omitempty"`
	DisableLocalEngine                          *bool          `json:"disableLocalEngine,omitempty"`
	DisableUpdate                               *bool          `json:"disableUpdate,omitempty"`
	DiskFlush                                   *string        `json:"diskFlush,omitempty"`
	DiskSizeMiB                                 *int           `json:"diskSizeMiB,omitempty"`
	DiskStats                                   *string        `json:"diskStats,omitempty"`
	DiskTRIM                                    *bool          `json:"diskTRIM,omitempty"`
	DisplayRestartDialog                        *bool          `json:"displayRestartDialog,omitempty"`
	DisplaySwitchWinLinContainers               *bool          `json:"displaySwitchWinLinContainers,omitempty"`
	Displayed18362Deprecation                   *bool          `json:"displayed18362Deprecation,omitempty"`
	DisplayedElectronPopup                      []string       `json:"displayedElectronPopup,omitempty"`
	DisplayedOnboarding                         *bool          `json:"displayedOnboarding,omitempty"`
	DnsInhibition                               *string        `json:"dnsInhibition,omitempty"`
	DockerAppLaunchPath                         *string        `json:"dockerAppLaunchPath,omitempty"`
	DockerBinInstallPath                        *string        `json:"dockerBinInstallPath,omitempty"`
	DockerDebugDefaultEnabled                   *bool          `json:"dockerDebugDefaultEnabled,omitempty"`
	DockerDesktopServerURL                      *string        `json:"dockerDesktopServerURL,omitempty"`
	DogfoodFeatureFlagsEnabled                  *bool          `json:"dogfoodFeatureFlagsEnabled,omitempty"`
	EciDockerSocketAllowDerivedImages           *bool          `json:"eciDockerSocketAllowDerivedImages,omitempty"`
	EciDockerSocketCmdList                      []string       `json:"eciDockerSocketCmdList,omitempty"`
	EciDockerSocketCmdListType                  *string        `json:"eciDockerSocketCmdListType,omitempty"`
	EciDockerSocketImgList                      []string       `json:"eciDockerSocketImgList,omitempty"`
	EnableCliHints                              *bool          `json:"enableCliHints,omitempty"`
	EnableCloud                                 *bool          `json:"enableCloud,omitempty"`
	EnableCloudGPUSupport                       *bool          `json:"enableCloudGPUSupport,omitempty"`
	EnableComposeV1Alias                        *bool          `json:"enableComposeV1Alias,omitempty"`
	EnableDefaultDockerSocket                   *bool          `json:"enableDefaultDockerSocket,omitempty"`
	EnableDockerAI                              *bool          `json:"enableDockerAI,omitempty"`
	EnableDockerMCPToolkit                      *bool          `json:"enableDockerMCPToolkit,omitempty"`
	EnableInference                             *bool          `json:"enableInference,omitempty"`
	EnableInferenceCORS                         *string        `json:"enableInferenceCORS,omitempty"`
	EnableInferenceGPUVariant                   *bool          `json:"enableInferenceGPUVariant,omitempty"`
	EnableInferenceTCP                          *bool          `json:"enableInferenceTCP,omitempty"`
	EnableInferenceTCPPort                      *int           `json:"enableInferenceTCPPort,omitempty"`
	EnableIntegrationWithDefaultWslDistro       *bool          `json:"enableIntegrationWithDefaultWslDistro,omitempty"`
	EnableIntegrityCheck                        *bool          `json:"enableIntegrityCheck,omitempty"`
	EnableSegmentDebug                          *bool          `json:"enableSegmentDebug,omitempty"`
	EnableWasmShims                             *bool          `json:"enableWasmShims,omitempty"`
	EnhancedContainerIsolation                  *bool          `json:"enhancedContainerIsolation,omitempty"`
	ExposeDockerAPIOnTCP2375                    *bool          `json:"exposeDockerAPIOnTCP2375,omitempty"`
	ExtensionsEnabled                           *bool          `json:"extensionsEnabled,omitempty"`
	ExtensionsPrivateMarketplace                *bool          `json:"extensionsPrivateMarketplace,omitempty"`
	ExtensionsPrivateMarketplaceAdminContactURL *string        `json:"extensionsPrivateMarketplaceAdminContactURL,omitempty"`
	FilesharingDirectories                      []string       `json:"filesharingDirectories,omitempty"`
	HcsEngineEnabled                            *bool          `json:"hcsEngineEnabled,omitempty"`
	HiddenSideNavTabs                           []string       `json:"hiddenSideNavTabs,omitempty"`
	HostNetworkingEnabled                       *bool          `json:"hostNetworkingEnabled,omitempty"`
	InferenceCanUseGPUVariant                   *bool          `json:"inferenceCanUseGPUVariant,omitempty"`
	InstallType                                 *string        `json:"installType,omitempty"`
	IntegratedWslDistros                        []string       `json:"integratedWslDistros,omitempty"`
	KernelForUDP                                *bool          `json:"kernelForUDP,omitempty"`
	KubernetesEnabled                           *bool          `json:"kubernetesEnabled,omitempty"`
	KubernetesImagesRepository                  *string        `json:"kubernetesImagesRepository,omitempty"`
	KubernetesMode                              *string        `json:"kubernetesMode,omitempty"`
	KubernetesNodesCount                        *int           `json:"kubernetesNodesCount,omitempty"`
	KubernetesNodesVersion                      *string        `json:"kubernetesNodesVersion,omitempty"`
	LastContainerdSnapshotterEnable             *bool          `json:"lastContainerdSnapshotterEnable,omitempty"`
	LastLoginDate                               *int           `json:"lastLoginDate,omitempty"`
	LatestBannerKey                             *string        `json:"latestBannerKey,omitempty"`
	LicenseTermsVersion                         *int           `json:"licenseTermsVersion,omitempty"`
	LifecycleTimeoutSeconds                     *int           `json:"lifecycleTimeoutSeconds,omitempty"`
	LinuxDockerdConfiguration                   map[string]any `json:"linuxDockerdConfiguration,omitempty"`
	MemoryMiB                                   *int           `json:"memoryMiB,omitempty"`
	NetworkType                                 *string        `json:"networkType,omitempty"`
	NoWindowsContainers                         *bool          `json:"noWindowsContainers,omitempty"`
	OnlyMarketplaceExtensions                   *bool          `json:"onlyMarketplaceExtensions,omitempty"`
	OpenUIOnStartupDisabled                     *bool          `json:"openUIOnStartupDisabled,omitempty"`
	OverrideProxyEmbeddedPAC                    *string        `json:"overrideProxyEmbeddedPAC,omitempty"`
	OverrideProxyExclude                        *string        `json:"overrideProxyExclude,omitempty"`
	OverrideProxyHttp                           *string        `json:"overrideProxyHttp,omitempty"`
	OverrideProxyHttps                          *string        `json:"overrideProxyHttps,omitempty"`
	OverrideProxyPAC                            *string        `json:"overrideProxyPAC,omitempty"`
	OverrideProxyTCP                            *string        `json:"overrideProxyTCP,omitempty"`
	OverrideWindowsDockerdPort                  *int           `json:"overrideWindowsDockerdPort,omitempty"`
	PortBindingBehavior                         *string        `json:"portBindingBehavior,omitempty"`
	ProxyEnableKerberosNTLM                     *bool          `json:"proxyEnableKerberosNTLM,omitempty"`
	ProxyHttpMode                               *string        `json:"proxyHttpMode,omitempty"`
	ProxyLocalhostPort                          *int           `json:"proxyLocalhostPort,omitempty"`
	RequireVmnetd                               *bool          `json:"requireVmnetd,omitempty"`
	RunWinServiceInWslMode                      *bool          `json:"runWinServiceInWslMode,omitempty"`
	SbomIndexing                                *bool          `json:"sbomIndexing,omitempty"`
	ScoutNotificationPopupsEnabled              *bool          `json:"scoutNotificationPopupsEnabled,omitempty"`
	ScoutOsNotificationsEnabled                 *bool          `json:"scoutOsNotificationsEnabled,omitempty"`
	SettingsVersion                             *int           `json:"settingsVersion,omitempty"`
	ShowAnnouncementNotifications               *bool          `json:"showAnnouncementNotifications,omitempty"`
	ShowExtensionsSystemContainers              *bool          `json:"showExtensionsSystemContainers,omitempty"`
	ShowGeneralNotifications                    *bool          `json:"showGeneralNotifications,omitempty"`
	ShowInstallScreen                           *bool          `json:"showInstallScreen,omitempty"`
	ShowKubernetesSystemContainers              *bool          `json:"showKubernetesSystemContainers,omitempty"`
	ShowPromotionalNotifications                *bool          `json:"showPromotionalNotifications,omitempty"`
	ShowSurveyNotifications                     *bool          `json:"showSurveyNotifications,omitempty"`
	SilentModulesUpdate                         *bool          `json:"silentModulesUpdate,omitempty"`
	SkipUpdateToWSLPrompt                       *bool          `json:"skipUpdateToWSLPrompt,omitempty"`
	SkipWSLMountPerfWarning                     *bool          `json:"skipWSLMountPerfWarning,omitempty"`
	SocksProxyPort                              *int           `json:"socksProxyPort,omitempty"`
	Stage                                       *bool          `json:"stage,omitempty"`
	SwapMiB                                     *int           `json:"swapMiB,omitempty"`
	SynchronizedDirectories                     []string       `json:"synchronizedDirectories,omitempty"`
	TerminalFontFamily                          *string        `json:"terminalFontFamily,omitempty"`
	TerminalFontSize                            *int           `json:"terminalFontSize,omitempty"`
	ThemeSource                                 *string        `json:"themeSource,omitempty"`
	UpdateAvailableTime                         *int           `json:"updateAvailableTime,omitempty"`
	UpdateHostsFile                             *bool          `json:"updateHostsFile,omitempty"`
	UpdateInstallTime                           *int           `json:"updateInstallTime,omitempty"`
	UseBackgroundIndexing                       *bool          `json:"useBackgroundIndexing,omitempty"`
	UseContainerdSnapshotter                    *bool          `json:"useContainerdSnapshotter,omitempty"`
	UseCredentialHelper                         *bool          `json:"useCredentialHelper,omitempty"`
	UseGrpcfuse                                 *bool          `json:"useGrpcfuse,omitempty"`
	UseLibkrun                                  *bool          `json:"useLibkrun,omitempty"`
	UseNightlyBuildUpdates                      *bool          `json:"useNightlyBuildUpdates,omitempty"`
	UseResourceSaver                            *bool          `json:"useResourceSaver,omitempty"`
	UseVirtualizationFramework                  *bool          `json:"useVirtualizationFramework,omitempty"`
	UseVirtualizationFrameworkRosetta           *bool          `json:"useVirtualizationFrameworkRosetta,omitempty"`
	UseVirtualizationFrameworkVirtioFS          *bool          `json:"useVirtualizationFrameworkVirtioFS,omitempty"`
	UseVpnkit                                   *bool          `json:"useVpnkit,omitempty"`
	UseWindowsContainers                        *bool          `json:"useWindowsContainers,omitempty"`
	VpnKitAllowedBindAddresses                  *string        `json:"vpnKitAllowedBindAddresses,omitempty"`
	VpnKitMTU                                   *int           `json:"vpnKitMTU,omitempty"`
	VpnKitMaxConnections                        *int           `json:"vpnKitMaxConnections,omitempty"`
	VpnKitMaxPortIdleTime                       *int           `json:"vpnKitMaxPortIdleTime,omitempty"`
	VpnKitTransparentProxy                      *bool          `json:"vpnKitTransparentProxy,omitempty"`
	VpnkitCIDR                                  string         `json:"vpnkitCIDR"`
	WindowsDockerdConfiguration                 map[string]any `json:"windowsDockerdConfiguration,omitempty"`
	WslDiskCompactionThresholdGb                *int           `json:"wslDiskCompactionThresholdGb,omitempty"`
	WslEngineEnabled                            *bool          `json:"wslEngineEnabled,omitempty"`
}

func (s *Settings) String() string {
	str, _ := json.MarshalIndent(s, "", "  ")
	return string(str)
}

func GetSettingsFromBackend(backendSocket string) (*Settings, error) {
	httpc := http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", backendSocket)
			},
		},
	}

	response, err := httpc.Get("http://ipc/app/settings/flat")
	if err != nil {
		return nil, err
	}

	settingsJson, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}

	settings := Settings{}
	err = json.Unmarshal(settingsJson, &settings)
	if err != nil {
		return nil, err
	}

	return &settings, nil
}
