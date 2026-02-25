import importlib
import pkgutil


class PluginLoader:

    def __init__(self, engine):
        self.engine = engine
        self.plugins = []

    # --------------------------------
    # AUTO LOAD ALL SCANNERS
    # --------------------------------
    def load_plugins(self):

        base_package = "modules"

        for finder, name, ispkg in pkgutil.walk_packages(
                path=["modules"], prefix="modules."):

            try:
                module = importlib.import_module(name)

                for attribute_name in dir(module):
                    attribute = getattr(module, attribute_name)

                    if isinstance(attribute, type):
                        if attribute_name.endswith("Scanner"):
                            instance = attribute(self.engine)
                            self.plugins.append(instance)

            except Exception:
                continue

        return self.plugins