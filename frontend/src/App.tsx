import { createHashRouter, RouterProvider } from "react-router";
import { appRoutes } from "@/app/routes";

import { I18nProvider, type Language } from "@/lib/i18n";
import { invoke } from "@/lib/backend";
import { hasNativeRuntime } from "@/lib/platform";
import { VpnProvider } from "@/app/VpnProvider";
import { ImportLinkDialog } from "@/components/ImportLinkDialog";
import { PluginRuntime } from "@/components/plugins/plugins-provider";
import { Toaster } from "react-hot-toast";

const router = createHashRouter(appRoutes);

function syncNativeLanguage(language: Language) {
  if (hasNativeRuntime()) {
    void invoke("set_ui_language", { language }).catch(() => undefined);
  }
}

export default function App() {
  return (
    <I18nProvider onLanguage={syncNativeLanguage}>
      <VpnProvider>
        <PluginRuntime>
          <RouterProvider router={router} />
          <ImportLinkDialog />
          <Toaster
            position="bottom-center"
            containerStyle={{ bottom: "calc(var(--app-viewport-bottom) + var(--safe-bottom) + var(--app-tabs) + 0.75rem)" }}
            toastOptions={{
              style: {
                background: "var(--card)",
                color: "var(--foreground)",
                border: "1px solid var(--border)",
                fontSize: "13px",
              },
            }}
          />
        </PluginRuntime>
      </VpnProvider>
    </I18nProvider>
  );
}
