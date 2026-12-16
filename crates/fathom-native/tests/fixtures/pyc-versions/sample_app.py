import json


def greet(name):
    return "hello " + name


class Widget:
    def render(self):
        return greet("widget")
