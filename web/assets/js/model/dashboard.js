const DashboardMixin = {
    data: () => ({dashboardSection: '', overview: null}),
    watch: {
        'logModal.visible'(on) { if (!on) this.clearDashboardRoute(['logs']); },
        'versionModal.visible'(on) { if (!on) this.clearDashboardRoute(['geodata', 'xray-version']); },
        'backupModal.visible'(on) { if (!on) this.clearDashboardRoute(['backup']); },
    },
    methods: {
        clearDashboardRoute(routes) {
            if (!routes.includes(location.hash.slice(1))) return;
            history.replaceState(history.state, '', location.pathname + location.search);
            window.dispatchEvent(new Event('hashchange'));
        },
        openDashboardRoute() {
            const route = location.hash.slice(1);
            if (this.dashboardSection === 'logs' && route !== 'logs') this.xraylogModal.visible = false;
            this.dashboardSection = route;
            document.getElementById('content-layout').scrollTop = 0;
            this.logModal.visible = route === 'logs';
            this.backupModal.visible = route === 'backup';
            if (!['xray-version', 'geodata'].includes(route)) {
                this.versionModal.visible = this.customGeoModal.visible = false;
            }
            if (route === 'logs') this.openLogs(true);
            if (route === 'geodata') {
                this.versionModal.show([], '2');
                this.loadCustomGeo();
            }
            if (route === 'xray-version') this.openSelectV2rayVersion();
            if (route === 'quality') this.loadQuality();
        },
        async refreshOverview() {
            if (!document.hidden && window.panelOverview) this.overview = await window.panelOverview();
        },
    },
    mounted() {
        window.addEventListener('hashchange', this.openDashboardRoute);
        this.openDashboardRoute();
        this.refreshOverview();
        this.overviewTimer = setInterval(this.refreshOverview, 30000);
    },
    beforeDestroy() {
        window.removeEventListener('hashchange', this.openDashboardRoute);
        clearInterval(this.overviewTimer);
    },
};
