class ScanProfile:

    PROFILES = {

        "fast": {
            "min_delay": 0.05,
            "max_delay": 0.2,
            "threads": 12,
            "enable_blind_sqli": False,
            "aggressive_mutation": False
        },

        "balanced": {
            "min_delay": 0.3,
            "max_delay": 1.2,
            "threads": 8,
            "enable_blind_sqli": True,
            "aggressive_mutation": False
        },

        "aggressive": {
            "min_delay": 0.1,
            "max_delay": 0.5,
            "threads": 16,
            "enable_blind_sqli": True,
            "aggressive_mutation": True
        },

        "stealth": {
            "min_delay": 1.0,
            "max_delay": 3.0,
            "threads": 3,
            "enable_blind_sqli": True,
            "aggressive_mutation": False
        }
    }

    @classmethod
    def get_profile(cls, name):

        return cls.PROFILES.get(name.lower(), cls.PROFILES["balanced"])