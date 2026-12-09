"""Original fixed state recurrences and binary64 operation order."""
from collections import deque

class FixedState:
    """Maintain one retuned fixed policy on its own actual completed audit stream."""

    def __init__(self, family, parameter):
        """Initialize a valid fixed rule; Equal intentionally ignores later feedback."""
        if family not in ('Equal','Hold','Window','History'):
            raise ValueError('Unknown fixed policy')
        if family == 'Window' and (type(parameter) is not int or parameter < 1):
            raise ValueError('Invalid window')
        if family in ('Hold','History') and (not isinstance(parameter,(int,float)) or not 0 <= parameter <= 1 or family == 'History' and parameter == 0):
            raise ValueError('Invalid response parameter')
        self.family, self.parameter = family, parameter
        self.state, self.count = .5, 0
        self.window = deque(maxlen=parameter if family == 'Window' else 1)

    def predict(self):
        """Return the pre-feedback state without advancing a clock."""
        return self.state

    def observe(self, bit):
        """Update after actual feedback; invalid input raises before any mutation."""
        if bit is None:
            return None
        if type(bit) not in (int,bool) or bit not in (0,1):
            raise ValueError('Expected binary completed feedback')
        prediction = self.state
        self.count += 1
        if self.family == 'Window':
            self.window.append(bit)
            self.state = sum(self.window)/len(self.window)
        elif self.family != 'Equal':
            prior = .5 if self.family == 'Hold' else self.state
            self.state = (1-self.parameter)*prior+self.parameter*bit
        return dict(k=self.count,bit=bit,prediction=prediction,error=(prediction-bit)**2)
